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
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes/scheme"
)

const (
	chartPath      = "../../charts/latest/azurelustre-csi-driver"
	componentLabel = "app.kubernetes.io/component"
)

type chart struct {
	binary    string
	path      string
	release   string
	namespace string
	flags     []string
}

func newChart(t *testing.T) chart {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "../../hack/ensure-helm.sh")
	cmd.Stderr = os.Stderr
	binary, err := cmd.Output()
	require.NoError(t, err)
	return chart{
		binary:    strings.TrimSpace(string(binary)),
		path:      chartPath,
		release:   "chart-test",
		namespace: "azurelustre-system",
	}
}

func (c chart) helm(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	return exec.CommandContext(t.Context(), c.binary, args...) // #nosec G204 -- pinned executable and test arguments
}

func (c chart) template(t *testing.T, flags ...string) *exec.Cmd {
	t.Helper()
	args := []string{"template", c.release, c.path, "--namespace", c.namespace}
	args = append(args, c.flags...)
	return c.helm(t, append(args, flags...)...)
}

func (c chart) requireError(t *testing.T, want string, flags ...string) {
	t.Helper()
	out, err := c.template(t, flags...).CombinedOutput()
	require.Error(t, err, "helm template unexpectedly succeeded")
	require.Contains(t, string(out), want)
}

type manifest interface {
	metav1.Object
	runtime.Object
}

type manifests []manifest

func (c chart) render(t *testing.T, flags ...string) manifests {
	t.Helper()
	cmd := c.template(t, flags...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, "%s", stderr.String())

	var result manifests
	docs := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
	decoder := scheme.Codecs.UniversalDeserializer()
	for {
		var raw runtime.RawExtension
		err := docs.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if len(raw.Raw) == 0 {
			continue
		}
		obj, _, err := decoder.Decode(raw.Raw, nil, nil)
		require.NoError(t, err)
		resource, ok := obj.(manifest)
		require.Truef(t, ok, "missing Kubernetes metadata on %T", obj)
		result = append(result, resource)
	}
	require.NotEmpty(t, result)
	return result
}

func all[T manifest](docs manifests, component string) []T {
	var matches []T
	for _, doc := range docs {
		if obj, ok := doc.(T); ok && (component == "" || obj.GetLabels()[componentLabel] == component) {
			matches = append(matches, obj)
		}
	}
	return matches
}

func one[T manifest](t *testing.T, docs manifests, component string) T {
	t.Helper()
	matches := all[T](docs, component)
	var kind T
	require.Lenf(t, matches, 1, "expected a single %T for component %q", kind, component)
	return matches[0]
}
