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

package helm

import (
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation"
)

func collectorConfig(t *testing.T, docs manifests) string {
	t.Helper()
	data := one[*corev1.ConfigMap](t, docs, collector).Data
	require.NotEmpty(t, data["geneva-redaction.lua"])
	require.NotEmpty(t, data["fluent-bit.conf"])
	return data["fluent-bit.conf"]
}

func setting(t *testing.T, config, key string) string {
	t.Helper()
	pattern := regexp.MustCompile(`(?m)^[ \t]*` + regexp.QuoteMeta(key) + `[ \t]+(\S+)$`)
	matches := pattern.FindAllStringSubmatch(config, -1)
	require.Lenf(t, matches, 1, "expected one Fluent Bit setting for %q", key)
	return matches[0][1]
}

func requireRecordIDs(t *testing.T, docs manifests, cluster, ext string) {
	t.Helper()
	config := collectorConfig(t, docs)
	for key, value := range map[string]string{"ClusterResourceId": cluster, "ExtensionResourceId": ext} {
		require.Regexp(t, `(?m)^\s*Add\s+`+key+`\s+"`+regexp.QuoteMeta(value)+`"$`, config)
	}
	for _, key := range []string{"ClusterResourceId", "ExtensionResourceId", "Node", "NamespaceName", "PodName", "ContainerName"} {
		require.Regexp(t, `(?m)^\s*Allowlist_key\s+`+key+`$`, config)
	}
}

func TestGenevaNamingAndSources(t *testing.T) {
	c := genevaChart(t)
	c.namespace = "geneva-chart-namespace"
	for _, tt := range []struct {
		name, release, fullname string
	}{
		{"standard", "chart-test", "geneva-chart-test"},
		{"truncation", "azurelustre-extension", ""},
		{"long release", strings.Repeat("r", 53), ""},
		{"long fullname", "chart-test", strings.Repeat("n", 63)},
		{"dotted", "team.csi", ""},
		{"numeric", "2csi", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c.release = tt.release
			docs := c.render(t, "--set-string", "Azure.Cluster.Cloud=AzurePublicCloud", "--set-string", "fullnameOverride="+tt.fullname)
			config := collectorConfig(t, docs)
			name := one[*corev1.Service](t, docs, exporter).Name
			require.Empty(t, validation.IsDNS1035Label(name))
			require.True(t, strings.HasSuffix(name, "-geneva-mds"))
			if tt.name == "standard" {
				require.Equal(t, "geneva-chart-test-geneva-mds", name)
			}
			require.Equal(t, name, one[*appsv1.Deployment](t, docs, exporter).Name)
			require.Equal(t, name+"."+c.namespace+".svc.cluster.local", setting(t, config, "Host"))
			require.Empty(t, validation.IsDNS1123Subdomain(one[*schedulingv1.PriorityClass](t, docs, "geneva").Name))

			paths := strings.Split(setting(t, config, "Path"), ",")
			seen := make(map[string]bool)
			for _, pattern := range paths {
				require.NotContains(t, seen, pattern)
				seen[pattern] = true
			}
			controller := one[*appsv1.Deployment](t, docs, "controller")
			requireSources(t, paths, controller.Name+"-1234567890-", controller.Namespace, controller.Spec.Template.Spec,
				[]string{"azurelustre", "liveness-probe", "csi-provisioner"})
			var flavors []string
			for _, node := range all[*appsv1.DaemonSet](docs, "node") {
				flavor := node.Spec.Template.Labels["flavor"]
				flavors = append(flavors, flavor)
				if tt.name == "truncation" && flavor == "azurelinux3" {
					require.Len(t, node.Name, 61)
				}
				requireSources(t, paths, node.Name+"-", node.Namespace, node.Spec.Template.Spec,
					[]string{"azurelustre", "liveness-probe", "lustre-loader", "node-driver-registrar"})
			}
			require.ElementsMatch(t, []string{"azurelinux3", "jammy", "noble"}, flavors)
		})
	}
}

func requireSources(t *testing.T, paths []string, prefix, namespace string, pod corev1.PodSpec, approved []string) {
	t.Helper()
	// ReplicaSets and DaemonSets truncate the generated name before adding a five-byte suffix.
	name := prefix[:min(len(prefix), 58)] + "bcdfg"
	var containers []string
	for _, c := range append(pod.InitContainers, pod.Containers...) {
		containers = append(containers, c.Name)
	}
	for _, container := range approved {
		require.Contains(t, containers, container)
		filename := "/var/log/containers/" + name + "_" + namespace + "_" + container + "-" + strings.Repeat("a", 64) + ".log"
		for file, want := range map[string]int{
			filename: 1,
			strings.Replace(filename, "_"+namespace+"_", "_other_", 1):         0,
			strings.Replace(filename, "/"+name+"_", "/unrelated-pod_", 1):      0,
			strings.Replace(filename, "_"+container+"-", "_debug-sidecar-", 1): 0,
		} {
			count := 0
			for _, pattern := range paths {
				matched, err := path.Match(pattern, file)
				require.NoError(t, err)
				if matched {
					count++
				}
			}
			require.Equal(t, want, count, file)
		}
	}
}

func TestGenevaCollectorConfig(t *testing.T) {
	docs := genevaChart(t).render(t)
	config := collectorConfig(t, docs)
	require.NotRegexp(t, `(?m)^\s*(Exclude_Path|Multiline|Parser_Firstline|Parsers_File)\s`, config)
	for key, value := range map[string]string{
		"Labels": "On", "Merge_Log": "Off", "multiline.parser": "cri",
		"Offset_Key": "cri_offset", "DB": "/tmp/azurelustre-tail.db", "Emitter_Storage.type": "filesystem",
	} {
		require.Equal(t, value, setting(t, config, key), key)
	}
	outputs := strings.Split(config, "[OUTPUT]")
	require.Len(t, outputs, 2)
	require.Equal(t, "forward", setting(t, outputs[1], "Name"))
	require.Equal(t, "Off", setting(t, outputs[1], "net.keepalive"))

	pod := one[*appsv1.DaemonSet](t, docs, collector).Spec.Template.Spec
	require.Len(t, pod.Containers, 1)
	require.Equal(t, "fluent-bit", pod.Containers[0].Name)
	require.Contains(t, pod.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "tmp", MountPath: "/tmp"})
	tmp := emptyDirLimits(t, pod)["tmp"]
	require.Positive(t, tmp)
	require.True(t, strings.HasPrefix(setting(t, config, "storage.path"), "/tmp/"))

	// An exporter outage should fill the disk queue, which counts what it drops,
	// before input pauses. Input should pause before the emitter rejects records.
	chunks, err := strconv.ParseInt(setting(t, config, "storage.max_chunks_up"), 10, 64)
	require.NoError(t, err)
	memory := resource.MustParse(setting(t, config, "Emitter_Mem_Buf_Limit"))
	queue := resource.MustParse(setting(t, config, "storage.total_limit_size"))
	const chunkSize = 2048000
	require.Less(t, queue.Value(), chunks*chunkSize)
	require.Less(t, chunks*chunkSize, memory.Value())
	// Chunks in memory are mapped from the queue's files, so they need no extra space.
	require.Less(t, queue.Value()+chunkSize, tmp)
}
