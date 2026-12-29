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

// Package helmutil renders the chart for tests.
package helmutil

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

// Object is a rendered Kubernetes object.
type Object interface {
	metav1.Object
	runtime.Object
}

// Binary returns the path of the repository's pinned Helm executable. The
// calling test must be two directories below the repository root.
func Binary(t *testing.T) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "../../hack/ensure-helm.sh")
	cmd.Stderr = os.Stderr
	binary, err := cmd.Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(binary))
}

// Render runs a helm template command and returns the objects that it prints.
func Render(t *testing.T, template *exec.Cmd) []Object {
	t.Helper()
	var stderr bytes.Buffer
	template.Stderr = &stderr
	out, err := template.Output()
	require.NoError(t, err, "%s", stderr.String())

	var objects []Object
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
		decoded, _, err := decoder.Decode(raw.Raw, nil, nil)
		require.NoError(t, err)
		object, ok := decoded.(Object)
		require.Truef(t, ok, "missing Kubernetes metadata on %T", decoded)
		objects = append(objects, object)
	}
	require.NotEmpty(t, objects)
	return objects
}
