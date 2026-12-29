/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package genevaruntime runs the rendered log collector in the chart's pinned
// Fluent Bit image. The tests need Docker.
package genevaruntime

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/azurelustre-csi-driver/test/utils/helmutil"
)

const (
	// enrich stands in for the Kubernetes API lookup. It also supplies fields
	// that only the chart may set, and changes the records of selected lines.
	enrich = `local pods = {
%s}
local changes = {
%s}
function enrich(tag, timestamp, _, metadata, r)
    r.kubernetes = pods[tag]()
    for _, k in ipairs({"Message", "ClusterResourceId", "extra"}) do r[k] = "` + secret + `" end
    r.Level, r.ContainerName, r.GenevaRedaction = "critical", "azurelustre", "applied"
    r.multiline_truncated = false
    local change = changes[tag .. (r.cri_offset or "")]
    if change then change(r, metadata) end
    return 2, timestamp, metadata, r
end
`

	// receiver prints the rejection counters and what the collector forwards. A
	// single stdout writer keeps counter text from splitting long records.
	receiver = `
[INPUT]
    Name fluentbit_metrics
    Tag counters
    Scrape_Interval 1
[INPUT]
    Name forward
    Listen 127.0.0.1
    Port %s
    Tag_Prefix received.
[OUTPUT]
    Name stdout
    Match_Regex ^(counters|received\.%s)$
    Format json_lines
`
)

// collector is a rendered collector, and the CSI pods whose logs it reads.
type collector struct {
	image  string
	config string
	filter string
	pods   []pod
}

type pod struct {
	name      string
	namespace string
	component string
	labels    map[string]string
}

type containerLog struct {
	pod       pod
	container string
	lines     []logLine
}

// logLine is a line of a log, and Lua code that changes the record made of it.
type logLine struct {
	text   string
	change string
}

// row is the part of a forwarded record that differs between messages.
type row struct {
	Level         int     `json:"Level"`
	ContainerName string  `json:"ContainerName"`
	PodName       string  `json:"PodName"`
	Date          float64 `json:"date"`
	Message       string  `json:"Message"`
}

func render(t *testing.T, release, fullname string) collector {
	t.Helper()
	// #nosec G204 -- pinned executable and test arguments
	cmd := exec.CommandContext(t.Context(), helmutil.Binary(t),
		"template", release, "../../charts/latest/azurelustre-csi-driver",
		"--namespace", "geneva-chart-namespace",
		"-f", "../helm/testdata/platform.yaml",
		"-f", "../helm/testdata/logging.yaml",
		"--set", "logging.enabled=true",
		"--set-string", "fullnameOverride="+fullname)

	var c collector
	var workloads []string
	for _, object := range helmutil.Render(t, cmd) {
		var template corev1.PodTemplateSpec
		switch object := object.(type) {
		case *corev1.ConfigMap:
			if config, ok := object.Data["fluent-bit.conf"]; ok {
				c.config, c.filter = config, object.Data["geneva-redaction.lua"]
			}
		case *appsv1.Deployment:
			template = object.Spec.Template
		case *appsv1.DaemonSet:
			template = object.Spec.Template
		}
		for _, container := range template.Spec.Containers {
			if container.Name == "fluent-bit" {
				c.image = container.Image
			}
		}
		component := template.Labels["app.kubernetes.io/component"]
		if containers[component] == nil {
			continue
		}
		// ReplicaSet and DaemonSet both use Kubernetes' generated-name limit.
		name := object.GetName() + "-"
		if component == "controller" {
			name += "1234567890-"
		}
		name = fmt.Sprintf("%.58sbcdf%d", name, len(c.pods))
		c.pods = append(c.pods, pod{name, object.GetNamespace(), component, template.Labels})
		workloads = append(workloads, component+"/"+template.Labels["flavor"])
	}
	require.ElementsMatch(t, []string{"controller/", "node/azurelinux3", "node/jammy", "node/noble"}, workloads)
	require.NotEmpty(t, c.image)
	c.config = localConfig(t, c.config)
	return c
}

// localConfig replaces the Kubernetes API and MDSD endpoints of the chart's
// configuration.
func localConfig(t *testing.T, config string) string {
	t.Helper()
	for _, edit := range []struct{ pattern, replacement string }{
		{`(?m)^( *Flush +)\d+$`, "${1}1"},
		{`(?m)^( *Log_Level +)\w+$`, "${1}error"},
		{`(?m)^( *Host +)\S+$`, "${1}127.0.0.1"},
		{
			`(?m)^ +Name +kubernetes\n(?: +\S.*\n)+`,
			"    Name lua\n    Match kube.*\n    Script /fluent-bit/etc/enrich.lua\n    Call enrich\n",
		},
	} {
		pattern := regexp.MustCompile(edit.pattern)
		require.Len(t, pattern.FindAllString(config, -1), 1, edit.pattern)
		config = pattern.ReplaceAllString(config, edit.replacement)
	}
	return config
}

// find returns what the group in pattern matches.
func find(t *testing.T, config, pattern string) string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(config)
	require.NotNil(t, match, pattern)
	return match[1]
}

func (l containerLog) path() string {
	return fmt.Sprintf("log/pods/%s_%s_uid/%s/0.log", l.pod.namespace, l.pod.name, l.container)
}

// prepare writes the collector's files, and lays out logs as the kubelet does.
// It returns their directory.
func (c collector) prepare(t *testing.T, logs ...containerLog) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"etc", "tmp", "log/containers"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o750))
	}
	var pods, changes []string
	for _, l := range logs {
		link := fmt.Sprintf("log/containers/%s_%s_%s-%s.log", l.pod.name, l.pod.namespace, l.container, strings.Repeat("a", 64))
		require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.Dir(l.path())), 0o750))
		require.NoError(t, os.Symlink("../../"+l.path(), filepath.Join(root, link)))

		tag := "kube.var." + strings.ReplaceAll(link, "/", ".")
		var labels []string
		for key, value := range l.pod.labels {
			labels = append(labels, fmt.Sprintf("[%q] = %q", key, value))
		}
		pods = append(pods, fmt.Sprintf(
			"[%q] = function() return {namespace_name = %q, pod_name = %q, container_name = %q, host = \"test\", labels = {%s}} end,\n",
			tag, l.pod.namespace, l.pod.name, l.container, strings.Join(labels, ", ")))

		var text []byte
		for _, line := range l.lines {
			if line.change != "" {
				changes = append(changes, fmt.Sprintf("[%q] = function(r, metadata) %s end,\n", tag+strconv.Itoa(len(text)), line.change))
			}
			text = append(text, line.text...)
		}
		require.NoError(t, os.WriteFile(filepath.Join(root, l.path()), text, 0o600))
	}
	for name, text := range map[string]string{
		"fluent-bit.conf":      c.config,
		"geneva-redaction.lua": c.filter,
		"enrich.lua":           fmt.Sprintf(enrich, strings.Join(pods, ""), strings.Join(changes, "")),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(root, "etc", name), []byte(text), 0o600))
	}
	return root
}

// run starts Fluent Bit with the files in root, and stops it after done returns
// true for a line that it prints.
func (c collector) run(t *testing.T, root string, done func(line string) bool) {
	t.Helper()
	// The deadline includes any image pull.
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Minute)
	defer stop()
	name := "geneva-runtime-" + rand.Text()
	// Run offline and unprivileged; /tmp stands in for the pod's emptyDir.
	// #nosec G204 -- pinned image and test directories
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", name,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--mount", "type=bind,src="+root+"/etc,dst=/fluent-bit/etc,readonly",
		"--mount", "type=bind,src="+root+"/log,dst=/var/log,readonly",
		"--mount", "type=bind,src="+root+"/tmp,dst=/tmp",
		"--entrypoint", "/fluent-bit/bin/fluent-bit",
		c.image, "-q", "-c", "/fluent-bit/etc/fluent-bit.conf")
	// Docker forwards SIGTERM; Fluent Bit then flushes and exits.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	var output, errorLog strings.Builder
	cmd.Stderr = &errorLog
	pipe, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		// #nosec G204 -- generated name
		if out, err := exec.CommandContext(t.Context(), "docker", "rm", "-f", name).CombinedOutput(); err != nil {
			t.Logf("docker rm: %v: %s", err, out)
		}
	}()

	lines := bufio.NewReader(io.TeeReader(pipe, &output))
	for line, err := lines.ReadString('\n'); err == nil; line, err = lines.ReadString('\n') {
		if done(line) {
			stop()
		}
	}
	err = cmd.Wait()
	text := output.String() + errorLog.String()
	for line := range strings.Lines(text) {
		if strings.Contains(line, secret) {
			t.Errorf("secret in output: %s", line)
		}
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		// The caller reports what is missing.
		t.Error("Fluent Bit did not finish within two minutes")
	case !errors.Is(err, context.Canceled):
		t.Fatalf("Fluent Bit failed: %v\n%s", err, text[max(0, len(text)-2000):])
	}
}

// fixtures returns the log of each container, the rows that the collector must
// forward and the number of records that each of its filters must reject.
func (c collector) fixtures(t *testing.T) ([]containerLog, []row, map[string]int) {
	t.Helper()
	var logs []containerLog
	var want []row
	rejections := map[string]int{}
	for _, pod := range c.pods {
		for _, container := range containers[pod.component] {
			log := containerLog{pod: pod, container: container}
			expected := messages[container]
			for _, m := range expected {
				log.lines = append(log.lines, logLine{text: m.frame()})
			}
			if container == "azurelustre" {
				sources := slices.Concat(wrongSources, wrongComponentSources[pod.component])
				for _, change := range slices.Concat(invalidRecords, sources) {
					log.lines = append(log.lines, logLine{stderr("rejected " + change), change})
				}
				// The CRI parser also emits lines that it cannot parse.
				unparsed := []string{klog("I", rpc) + "\n", frame("2026-02-31T12:00:00.123456789Z", "stderr", "F", rpc)}
				for _, text := range slices.Concat(unparsed, splitFrames) {
					log.lines = append(log.lines, logLine{text: text})
				}
				expected = slices.Concat(expected, splitMessages)
				rejections["geneva_source_rejections"] += len(sources)
				rejections["geneva_message_rejections"] += len(invalidRecords) + len(unparsed)
			}
			logs = append(logs, log)
			for _, m := range expected {
				date, err := time.Parse(time.RFC3339Nano, cmp.Or(m.time, eventTime))
				require.NoError(t, err)
				want = append(want, row{m.level, container, pod.name, float64(date.Unix()), m.want})
			}
		}
	}
	return logs, want, rejections
}

// requireForwarded sends logs through the collector, which must forward exactly
// the rows in want and count the given rejections.
func (c collector) requireForwarded(t *testing.T, logs []containerLog, want []row, rejections map[string]int) {
	t.Helper()
	c.config += fmt.Sprintf(receiver, find(t, c.config, `(?m)^ *Port +(\d+)$`), find(t, c.config, `(?m)^ *Rule .* (\S+) false$`))
	counter := regexp.MustCompile(`fluentbit_filter_drop_records_total\{name="(geneva_\w+_rejections)"\} = (\d+)`)
	counts := map[string]int{}
	var records []string
	c.run(t, c.prepare(t, logs...), func(line string) bool {
		if strings.HasPrefix(line, "{") {
			records = append(records, line)
		}
		for _, match := range counter.FindAllStringSubmatch(line, -1) {
			count, err := strconv.Atoi(match[2])
			require.NoError(t, err)
			counts[match[1]] = count
		}
		return len(records) >= len(want) && maps.Equal(counts, rejections)
	})
	assert.Equal(t, rejections, counts)

	columns := []string{
		"ClusterResourceId", "ContainerName", "ExtensionResourceId", "Level", "LogSourceName", "Message",
		"NamespaceName", "Node", "PodName", "Region", "ServiceName", "date",
	}
	var got []row
	for _, record := range records {
		var fields map[string]any
		require.NoError(t, json.Unmarshal([]byte(record), &fields))
		require.Equal(t, columns, slices.Sorted(maps.Keys(fields)))
		var r row
		require.NoError(t, json.Unmarshal([]byte(record), &r))
		got = append(got, r)
	}
	requireSame(t, want, got)
}

// requireSame compares two lists without regard to order, and reports the first
// differences.
func requireSame[T comparable](t *testing.T, want, got []T) {
	t.Helper()
	missing, unexpected := subtract(want, got), subtract(got, want)
	for _, v := range missing[:min(len(missing), 5)] {
		t.Errorf("missing: %.400s", fmt.Sprintf("%+v", v))
	}
	for _, v := range unexpected[:min(len(unexpected), 5)] {
		t.Errorf("unexpected: %.400s", fmt.Sprintf("%+v", v))
	}
	if len(missing)+len(unexpected) > 0 {
		t.Fatalf("%d of %d are missing, and %d are unexpected", len(missing), len(want), len(unexpected))
	}
}

// subtract returns the elements of a without those of b.
func subtract[T comparable](a, b []T) []T {
	count := map[T]int{}
	for _, v := range b {
		count[v]++
	}
	var rest []T
	for _, v := range a {
		if count[v]--; count[v] < 0 {
			rest = append(rest, v)
		}
	}
	return rest
}

func TestLogFilters(t *testing.T) {
	for release, fullname := range map[string]string{
		"azurelustre-extension": "",
		"chart-test":            strings.Repeat("n", 63),
	} {
		t.Run(release, func(t *testing.T) {
			c := render(t, release, fullname)
			logs, want, rejections := c.fixtures(t)
			c.requireForwarded(t, logs, want, rejections)
		})
	}
}

// TestRedactionFailure expects the collector to forward nothing if redaction
// fails: protected mode returns the unmodified record after a Lua error.
func TestRedactionFailure(t *testing.T) {
	c := render(t, "azurelustre-extension", "")
	logs, want, rejections := c.fixtures(t)
	c.filter = `function redact() error("fixture-policy-error") end`
	rejections["geneva_message_rejections"] += len(want)
	c.requireForwarded(t, logs, nil, rejections)
}

// TestRestartAndRotation restarts the collector and rotates a log, without
// losing messages or an open key.
func TestRestartAndRotation(t *testing.T) {
	c := render(t, "azurelustre-extension", "")
	// Print messages before the queue, which could repeat them after a restart.
	queue := regexp.MustCompile(`(?m)^\[FILTER\]\n +Name +rewrite_tag$`).FindStringIndex(c.config)
	require.NotNil(t, queue)
	c.config = c.config[:queue[0]] + "[OUTPUT]\n    Name stdout\n    Match kube.*\n    Format json_lines\n"
	source := containerLog{pod: c.pods[0], container: "azurelustre"}
	root := c.prepare(t, source)
	path := filepath.Join(root, source.path())

	write := func(frames ...string) {
		t.Helper()
		require.NoError(t, appendTo(path, frames...))
	}
	run := func(want []string, afterFirst func()) {
		t.Helper()
		var got []string
		c.run(t, root, func(line string) bool {
			if strings.HasPrefix(line, "{") {
				var record struct {
					Message string `json:"Message"`
				}
				require.NoError(t, json.Unmarshal([]byte(line), &record))
				got = append(got, record.Message)
				if len(got) == 1 && afterFirst != nil {
					go afterFirst()
				}
			}
			return len(got) >= len(want) && slices.Contains(got, want[len(want)-1])
		})
		requireSame(t, want, got)
		// Fluent Bit mixes the lines of a renamed file with those of the new one.
		if afterFirst == nil && !slices.Equal(want, got) {
			t.Fatalf("messages are out of order: %.80q", got)
		}
	}
	busy := "busy" + strings.Repeat(" stream", 2300)

	// A restart loses the join of a CRI message and the state of the filter.
	write(stderr("before restart"), stderr(beginKey), frame(eventTime, "stdout", "P", "unfinished "+secret))
	run([]string{"before restart", beginKey}, nil)

	// More than 64 KiB from one stream must not hide where the other one was.
	write(stdout(secret), stdout("recovered\r"))
	write(slices.Repeat([]string{stdout(busy)}, 5)...)
	write(stderr(secret), stderr(endKey), stderr("after restart"))
	run([]string{"recovered", busy, busy, busy, busy, busy, "[REDACTED]", endKey, "after restart"}, nil)

	write(slices.Repeat([]string{stdout(busy)}, 5)...)
	write(stderr(beginKey), stderr(secret), stderr(endKey), stderr("quiet"))
	run([]string{busy, busy, busy, busy, busy, beginKey, "[REDACTED]", endKey, "quiet"}, nil)

	// The new file is read while lines of the renamed one are still queued, so
	// the end of the key arrives before its first line.
	want := []string{"before rotation"}
	var burst []string
	for n := range 2000 {
		message := klog("I", fmt.Sprintf("request %d", n)+strings.Repeat(" detail", 20))
		want = append(want, message)
		burst = append(burst, stderr(message))
	}
	want = append(want, beginKey, "[REDACTED]", "[REDACTED]", endKey, "between rotations", "after rotation")
	write(stderr("before rotation"))
	rotated := make(chan error, 1)
	run(want, func() {
		err := errors.Join(
			appendTo(path, append(burst, stderr(beginKey), stderr(secret))...),
			rotate(path, ".1", stderr(secret), stderr(endKey), stderr("between rotations")))
		time.Sleep(10 * time.Second) // The kubelet checks the size of a log this often.
		rotated <- errors.Join(err, rotate(path, ".2", stderr("after rotation")))
	})
	require.NoError(t, <-rotated)
}

// appendTo writes each frame on its own, like the container runtime.
func appendTo(path string, frames ...string) error {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- test directory
	if err != nil {
		return err
	}
	for _, text := range frames {
		if _, err := file.WriteString(text); err != nil {
			return errors.Join(err, file.Close())
		}
	}
	return file.Close()
}

// rotate renames a log before the new one exists, like the kubelet.
func rotate(path, suffix string, frames ...string) error {
	if err := os.Rename(path, path+suffix); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	return appendTo(path, frames...)
}
