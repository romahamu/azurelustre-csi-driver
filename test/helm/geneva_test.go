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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"sigs.k8s.io/yaml"
)

const (
	collector = "geneva-collector"
	exporter  = "geneva-mds"
	tenant    = "00000000-0000-0000-0000-000000000001"
	clusterID = "/subscriptions/" + tenant + "/resourceGroups/test/providers/Microsoft.ContainerService/managedClusters/chart-test"
	extension = "/providers/Microsoft.KubernetesConfiguration/extensions/geneva-test-extension"
	role      = "_subscriptions_" + tenant + "_resourcegroups_test_providers_microsoft.containerservice_managedclusters_chart-test"
)

func genevaChart(t *testing.T) chart {
	t.Helper()
	c := newChart(t)
	c.flags = []string{"-f", "testdata/platform.yaml", "-f", "testdata/logging.yaml", "--set", "logging.enabled=true"}
	return c
}

func managedChart(t *testing.T, profile string) chart {
	t.Helper()
	c := newChart(t)
	dir := t.TempDir()
	require.NoError(t, os.CopyFS(dir, os.DirFS(c.path)))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "files/geneva-profile"), []byte(profile+"\n"), 0o600))
	c.path = dir
	c.flags = []string{"-f", "testdata/platform.yaml"}
	return c
}

func telemetry(docs manifests) manifests {
	var result manifests
	for _, doc := range docs {
		if strings.HasPrefix(doc.GetLabels()[componentLabel], "geneva") {
			result = append(result, doc)
		}
	}
	return result
}

func requireCSI(t *testing.T, docs manifests) {
	t.Helper()
	one[*storagev1.CSIDriver](t, docs, "")
	one[*appsv1.Deployment](t, docs, "controller")
	require.Len(t, all[*appsv1.DaemonSet](docs, "node"), 3)
}

func exporterEnv(t *testing.T, docs manifests) map[string]corev1.EnvVar {
	t.Helper()
	pod := one[*appsv1.Deployment](t, docs, exporter).Spec.Template.Spec
	require.Len(t, pod.Containers, 1)
	require.Equal(t, "mdsd", pod.Containers[0].Name)
	env := make(map[string]corev1.EnvVar)
	for _, v := range pod.Containers[0].Env {
		require.NotContains(t, env, v.Name)
		env[v.Name] = v
	}
	return env
}

func TestGenevaCloudEnablement(t *testing.T) {
	standalone := newChart(t)
	managed := managedChart(t, "test")
	for _, tt := range []struct {
		name  string
		chart chart
		flags []string
	}{
		{"standalone default", standalone, []string{"-f", "testdata/platform.yaml", "--set", "logging.geneva.replicas=0,logging.geneva.fluentForwardPort=9999"}},
		{"standalone string opt-out", standalone, []string{"--set-string", "Azure.Cluster.Cloud=AZUREPUBLICCLOUD,logging.enabled=false"}},
		{"managed opt-out", managed, []string{"--set", "logging.enabled=false"}},
		{"managed string opt-out", managed, []string{"--set-string", "logging.enabled=false"}},
		{"managed malformed cluster opt-out", managed, []string{"--set-string", "Azure.Cluster=unknown,logging.enabled=false"}},
		// --reuse-values from older charts omits the entire logging subtree.
		{"reused legacy defaults", managed, []string{"--set", "logging=null"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			docs := tt.chart.render(t, tt.flags...)
			requireCSI(t, docs)
			require.Empty(t, telemetry(docs))
		})
	}
	for _, setting := range []string{
		"Azure.Cluster.Cloud=AZURECHINACLOUD", "Azure.Cluster.Cloud=AzureUSGovernmentCloud",
		"Azure.Cluster.Cloud=unknown", "Azure.Cluster=unknown", "Azure=unknown",
		"Azure.Cluster.Cloud=", "Azure.Cluster.Cloud=null", "Azure.Cluster=null", "Azure=null",
	} {
		t.Run(setting, func(t *testing.T) {
			// Disabled clouds must not evaluate either the metadata or the destination.
			docs := standalone.render(t, "--set", "logging.enabled=true,logging.geneva.account=,logging.geneva.replicas=0", "--set", setting)
			requireCSI(t, docs)
			require.Empty(t, telemetry(docs))
			docs = managed.render(t, "--set", setting)
			requireCSI(t, docs)
			require.Empty(t, telemetry(docs))
		})
	}
	docs := managed.render(t, "--set-string", "Azure.Cluster.Cloud= azurepubliccloud ")
	require.Equal(t, "AzurePublicCloud", exporterEnv(t, docs)["customEnvironment"].Value)
	managed.requireError(t, "--reset-then-reuse-values", "--set", "logging.enabled=true,logging.geneva=null,logging.collector=null")
}

func TestGenevaReleaseProfiles(t *testing.T) {
	for _, tt := range []struct {
		profile, account, namespace, revision string
	}{
		{"test", "AZSCTestLogs", "AZSCTestCSI", "1.1"},
		{"production", "AZSClogs", "AZSCSILogs", "2.2"},
	} {
		t.Run(tt.profile, func(t *testing.T) {
			c := managedChart(t, tt.profile)
			shipped := exporterEnv(t, c.render(t))
			require.Equal(t, "DiagnosticsProd", shipped["MONITORING_GCS_ENVIRONMENT"].Value)
			require.Equal(t, tt.account, shipped["MONITORING_GCS_ACCOUNT"].Value)
			require.Equal(t, tt.namespace, shipped["MONITORING_GCS_NAMESPACE"].Value)
			require.NotEmpty(t, shipped["MONITORING_CONFIG_VERSION"].Value)

			// The approved revisions may coincide. Give each route a distinct
			// revision and check that a missing one never inherits the other.
			path := filepath.Join(c.path, "files/geneva.yaml")
			data, err := os.ReadFile(path) // #nosec G304 -- test chart under t.TempDir
			require.NoError(t, err)
			var config map[string]map[string]map[string]string
			require.NoError(t, yaml.Unmarshal(data, &config))
			for profile, version := range map[string]string{"test": "1.1", "production": "2.2"} {
				config["routes"][profile]["configVersion"] = version
			}
			data, err = yaml.Marshal(config)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, data, 0o600))
			require.Equal(t, tt.revision, exporterEnv(t, c.render(t))["MONITORING_CONFIG_VERSION"].Value)

			config["routes"][tt.profile]["configVersion"] = ""
			data, err = yaml.Marshal(config)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, data, 0o600))
			c.requireError(t, "approved GCS configVersion")
		})
	}
}

func TestGenevaManagedOverrides(t *testing.T) {
	c := managedChart(t, "production")
	for _, field := range []string{"geneva.account", "geneva.source", "geneva.image.tag", "collector.image.repository"} {
		t.Run(field, func(t *testing.T) {
			c.requireError(t, "fixed by the extension package", "--set-string", "logging."+field+"=other")
		})
	}
}

func TestGenevaInvalidSettings(t *testing.T) {
	c := genevaChart(t)
	for _, setting := range []string{
		"enabled=yes", "geneva.source=*", "geneva.source=kube.raw", "geneva.environment=",
		"geneva.account= ", "geneva.namespace=", "geneva.configVersion=", "geneva.replicas=0",
		"geneva.region=eastus", "geneva.fluentForwardPort=65536", "geneva.fluentForwardPort=0",
		"geneva.fluentForwardPort=8888", "geneva.fluentForwardPort=8889", "geneva.fluentForwardPort=9999",
		"geneva.extensionResourceId=" + clusterID + extension + "-other",
		"geneva.extensionResourceId=" + clusterID + "-other" + extension,
		"geneva.tenant=other-subscription", "geneva.role=" + clusterID, "geneva.role=unqualified-role",
	} {
		t.Run(setting, func(t *testing.T) {
			field, _, _ := strings.Cut(setting, "=")
			if field == "geneva.tenant" || field == "geneva.role" {
				field += " must match"
			}
			c.requireError(t, "logging."+field, "--set-string", "logging."+setting)
		})
	}
}

func TestGenevaAdapterPorts(t *testing.T) {
	const adapter = `- image: example.invalid/adapter
  args: ["--token-server-listening-port=18888", "--token-server-forwarding-port", "18889"]
  livenessProbe: {httpGet: {path: /healthz, port: 19999}}`
	c := managedChart(t, "test")
	for _, port := range []string{"18888", "18889", "19999"} {
		t.Run(port, func(t *testing.T) {
			c.requireError(t, "logging.geneva.fluentForwardPort", "--set-literal", "Azure.Identity.MSIAdapterYaml="+adapter,
				"--set", "logging.geneva.fluentForwardPort="+port)
		})
		t.Run(port+" becomes the default port", func(t *testing.T) {
			injected := "Azure.Identity.MSIAdapterYaml=" + strings.Replace(adapter, port, "8130", 1)
			requireMetadataResult(t, c.render(t, "--set-literal", injected),
				"Azure.Identity.MSIAdapterYaml uses the default logging.geneva.fluentForwardPort")
			requireMetadataResult(t, c.render(t, "--set-literal", injected, "--set", "logging.geneva.fluentForwardPort=18130"), "")
		})
	}
}

func requireMetadataResult(t *testing.T, docs manifests, reason string) {
	t.Helper()
	requireCSI(t, docs)
	if reason == "" {
		one[*appsv1.Deployment](t, docs, exporter)
		one[*appsv1.DaemonSet](t, docs, collector)
		require.Empty(t, all[*corev1.ConfigMap](docs, "geneva-status"))
		return
	}
	require.Len(t, telemetry(docs), 1)
	status := one[*corev1.ConfigMap](t, docs, "geneva-status")
	require.Equal(t, "geneva-chart-test-telemetry-status", status.Name)
	require.Equal(t, "azurelustre-system", status.Namespace)
	require.Equal(t, map[string]string{"enabled": "false", "reason": reason}, status.Data)
}

func TestGenevaInvalidMetadata(t *testing.T) {
	c := genevaChart(t)
	managed := managedChart(t, "production")
	arc := strings.Replace(clusterID, "Microsoft.ContainerService/managedClusters", "Microsoft.Kubernetes/connectedClusters", 1)
	for _, tt := range []struct {
		name, setting, reason string
	}{
		{"region syntax", "Azure.Cluster.Region=west-us", "Azure.Cluster.Region is invalid"},
		{"cluster missing", "Azure.Cluster.ResourceId=", "Azure.Cluster.ResourceId is missing"},
		{"incomplete ID", "Azure.Cluster.ResourceId=/subscriptions/test", "Azure.Cluster.ResourceId is invalid"},
		{"extra segments", "Azure.Cluster.ResourceId=" + clusterID + "/invalid", "Azure.Cluster.ResourceId is invalid"},
		{"Arc cluster", "Azure.Cluster.ResourceId=" + arc + ",Azure.Extension.ResourceId=" + arc + extension, "Azure.Cluster.ResourceId is invalid"},
		{"extension missing", "Azure.Extension.ResourceId=", "Azure.Extension.ResourceId is missing"},
		{"extension scalar", "Azure.Extension=not-a-map", "Azure.Extension.ResourceId is missing"},
		{"extension fallback", "Azure.Extension=not-a-map,logging.geneva.extensionResourceId=" + clusterID + extension, ""},
		{"extension name only", "Azure.Extension.ResourceId=friendly-name", "Azure.Extension.ResourceId is invalid"},
		{"wrong cluster", "Azure.Extension.ResourceId=" + clusterID + "-other" + extension, "Azure.Extension.ResourceId is invalid"},
		{"name mismatch", "Azure.Extension.Name=other", "Azure.Extension.Name does not match Azure.Extension.ResourceId"},
		{"identity disabled", "Azure.Identity.isEnabled=false", "Azure.Identity.isEnabled is not true"},
		{"unsupported identity", "Azure.Identity.Type=SystemAssigned", "Azure.Identity.Type is unsupported"},
		{"supported identity", "Azure.Identity.Type=AKSCreated", ""},
		{"adapter missing", "Azure.Identity.MSIAdapterYaml=", "Azure.Identity.MSIAdapterYaml is missing"},
		{
			"ordered issues", "Azure.Cluster.Region=,Azure.Cluster.ResourceId=/subscriptions/test,Azure.Identity.isEnabled=false",
			"Azure.Cluster.Region is missing; Azure.Cluster.ResourceId is invalid; Azure.Identity.isEnabled is not true",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireMetadataResult(t, c.render(t, "--set-string", tt.setting), tt.reason)
		})
	}
	t.Run("missing identity", func(t *testing.T) {
		requireMetadataResult(t, c.render(t, "--set", "Azure.Identity=null"),
			"Azure.Identity.isEnabled is not true; Azure.Identity.MSIAdapterYaml is missing")
	})
	t.Run("managed missing region", func(t *testing.T) {
		requireMetadataResult(t, managed.render(t, "--set-string", "Azure.Cluster.Region="), "Azure.Cluster.Region is missing")
	})
}

func TestGenevaAdapterMetadata(t *testing.T) {
	const (
		field   = "Azure.Identity.MSIAdapterYaml="
		invalid = "Azure.Identity.MSIAdapterYaml is invalid"
	)
	c := genevaChart(t)
	managed := managedChart(t, "test")
	for _, value := range []string{
		"- image: a\n- image: b", "image: a", "- command: [x]", "- image: [", "- image: [a]", "---\n- image: a",
	} {
		t.Run(value, func(t *testing.T) {
			requireMetadataResult(t, c.render(t, "--set-literal", field+value), invalid)
		})
	}
	for _, value := range []string{
		"command: /adapter", "command: [false]", "args: [123]", "args: null", "restartPolicy: Never",
		"livenessProbe: false", "resources: []", "securityContext: invalid", "imagePullPolicy: 1",
	} {
		t.Run(value, func(t *testing.T) {
			requireMetadataResult(t, c.render(t, "--set-literal", field+"- image: a\n  "+value), invalid)
		})
	}
	requireMetadataResult(t, c.render(t, "--set-json", field+`[{"image":"a"}]`), invalid)
	requireMetadataResult(t, managed.render(t, "--set-literal", field+"- image: a\n  args: wrong-type"), invalid)
	requireMetadataResult(t, c.render(t, "--set-literal", field+"- image: a"), "")
	requireMetadataResult(t, managed.render(t, "--set-literal", field+"- image: a\n  command: []\n  args: [\"123\"]"), "")
}

func TestGenevaIdentity(t *testing.T) {
	c := genevaChart(t)
	groupID := func(group string) string { return strings.Replace(clusterID, "Groups/test", "Groups/"+group, 1) }
	groupRole := func(group string) string { return strings.Replace(role, "groups_test", "groups_"+group, 1) }
	mixed := "0000000A-0000-0000-0000-00000000000B"
	mixedID := strings.Replace(clusterID, tenant, mixed, 1)
	for _, tt := range []struct {
		name, id, wantRole string
	}{
		{"canonical", strings.ToUpper(clusterID) + "/", role},
		{"different cluster", clusterID + "-other", role + "-other"},
		{"parentheses", groupID("sample(qa)"), groupRole("sample(qa)")},
		{"Unicode uppercase", groupID("rg-\u00d6"), groupRole("rg--") + ".096d56db52d4"},
		{"Unicode lowercase", groupID("rg-\u00f6"), groupRole("rg--") + ".096d56db52d4"},
		{"Unicode distinct", groupID("rg-\u00fc"), groupRole("rg--") + ".8d445e88442f"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ext := strings.TrimSuffix(tt.id, "/") + extension
			docs := c.render(t, "--set-string", "Azure.Cluster.ResourceId="+tt.id,
				"--set-string", "Azure.Extension.ResourceId="+ext, "--set-string", "Azure.Extension.Name=")
			env := exporterEnv(t, docs)
			require.Equal(t, tenant, env["TENANT"].Value)
			require.Equal(t, tt.wantRole, env["ROLE"].Value)
			require.Equal(t, tt.id, env["customResourceId"].Value)
			requireRecordIDs(t, docs, tt.id, ext)
		})
	}
	t.Run("case-only overrides", func(t *testing.T) {
		docs := c.render(t, "--set-string", "Azure.Cluster.ResourceId="+mixedID,
			"--set-string", "Azure.Extension.ResourceId="+mixedID+extension,
			"--set-string", "logging.geneva.tenant="+mixed,
			"--set-string", "logging.geneva.role="+strings.ReplaceAll(mixedID, "/", "_"))
		env := exporterEnv(t, docs)
		require.Equal(t, strings.ToLower(mixed), env["TENANT"].Value)
		require.Equal(t, strings.Replace(role, tenant, strings.ToLower(mixed), 1), env["ROLE"].Value)
	})
}

func TestGenevaExporterDimensions(t *testing.T) {
	c := genevaChart(t)
	for _, tt := range []struct {
		name, namespace string
		flags           []string
	}{
		{"default", c.namespace, nil},
		{"another namespace", c.namespace + "-another-installation", nil},
		{"matching overrides and fallbacks", c.namespace, []string{
			"--set-string", "Azure.Extension.Name=,Azure.Extension.ResourceId=,Azure.Cluster.Region=",
			"--set-string", "logging.geneva.tenant=" + tenant + ",logging.geneva.role=" + role,
			"--set-string", "logging.geneva.extensionResourceId=" + clusterID + extension + ",logging.geneva.region=westus",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c.namespace = tt.namespace
			docs := c.render(t, tt.flags...)
			env := exporterEnv(t, docs)
			require.Equal(t, tenant, env["TENANT"].Value)
			require.Equal(t, tenant, env["MONITORING_TENANT"].Value)
			require.Equal(t, role, env["ROLE"].Value)
			require.Equal(t, role, env["MONITORING_ROLE"].Value)
			require.Equal(t, "westus", env["MONITORING_GCS_REGION"].Value)
			for name, path := range map[string]string{"GENEVA_POD_NAMESPACE": "metadata.namespace", "GENEVA_POD_NAME": "metadata.name"} {
				require.NotNil(t, env[name].ValueFrom)
				require.NotNil(t, env[name].ValueFrom.FieldRef)
				require.Equal(t, path, env[name].ValueFrom.FieldRef.FieldPath)
			}
			require.Equal(t, "$(GENEVA_POD_NAMESPACE).$(GENEVA_POD_NAME)", env["ROLEINSTANCE"].Value)
			require.Equal(t, "$(ROLEINSTANCE)", env["MONITORING_ROLE_INSTANCE"].Value)
			requireRecordIDs(t, docs, clusterID, clusterID+extension)
		})
	}
}
