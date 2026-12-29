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
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func rbacResources(docs manifests) manifests {
	var rbac manifests
	for _, doc := range docs {
		if doc.GetObjectKind().GroupVersionKind().Group == rbacv1.GroupName {
			rbac = append(rbac, doc)
		}
	}
	return rbac
}

func TestGenevaCollectorRBAC(t *testing.T) {
	c := genevaChart(t)
	for _, namespace := range []string{c.namespace, c.namespace + "-another-installation"} {
		t.Run(namespace, func(t *testing.T) {
			c.namespace = namespace
			docs := c.render(t)
			require.Len(t, all[manifest](rbacResources(docs), collector), 2)
			account := one[*corev1.ServiceAccount](t, docs, collector)
			require.Equal(t, "geneva-chart-test-geneva-collector", account.Name)
			require.Equal(t, namespace, account.Namespace)
			require.Equal(t, account.Name, one[*appsv1.DaemonSet](t, docs, collector).Spec.Template.Spec.ServiceAccountName)
			reader := one[*rbacv1.Role](t, docs, collector)
			require.Equal(t, account.Name, reader.Name)
			require.Equal(t, namespace, reader.Namespace)
			require.Equal(t, []rbacv1.PolicyRule{{
				APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list", "watch"},
			}}, reader.Rules)
			binding := one[*rbacv1.RoleBinding](t, docs, collector)
			require.Equal(t, reader.Name, binding.Name)
			require.Equal(t, namespace, binding.Namespace)
			require.Equal(t, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: reader.Name}, binding.RoleRef)
			require.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: account.Name, Namespace: namespace}}, binding.Subjects)
		})
	}
}

func TestGenevaExporterRBAC(t *testing.T) {
	c := genevaChart(t)
	for _, namespace := range []string{c.namespace, c.namespace + "-another-installation"} {
		t.Run(namespace, func(t *testing.T) {
			c.namespace = namespace
			docs := c.render(t)
			require.Len(t, all[manifest](rbacResources(docs), exporter), 2)
			account := one[*corev1.ServiceAccount](t, docs, exporter)
			require.Equal(t, "geneva-chart-test-geneva-mds", account.Name)
			require.Equal(t, namespace, account.Namespace)
			require.Equal(t, account.Name, one[*appsv1.Deployment](t, docs, exporter).Spec.Template.Spec.ServiceAccountName)
			reader := one[*rbacv1.ClusterRole](t, docs, exporter)
			require.Equal(t, namespace+".geneva-chart-test-geneva-token", reader.Name)
			require.Empty(t, reader.Namespace)
			require.Nil(t, reader.AggregationRule)
			require.Equal(t, []rbacv1.PolicyRule{{
				APIGroups: []string{""}, Resources: []string{"secrets"},
				ResourceNames: []string{"extensions-aad-msi-token"}, Verbs: []string{"get", "watch"},
			}}, reader.Rules)
			binding := one[*rbacv1.ClusterRoleBinding](t, docs, exporter)
			require.Equal(t, reader.Name, binding.Name)
			require.Empty(t, binding.Namespace)
			require.Equal(t, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: reader.Name}, binding.RoleRef)
			require.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: account.Name, Namespace: namespace}}, binding.Subjects)
		})
	}
}

func TestGenevaPreprovisionedRBAC(t *testing.T) {
	docs := genevaChart(t).render(t, "--set", "rbac.create=false")
	require.Empty(t, rbacResources(docs))
	for _, component := range []string{collector, exporter} {
		require.Equal(t, "geneva-chart-test-"+component, one[*corev1.ServiceAccount](t, docs, component).Name)
	}
}

func TestGenevaForwardPolicy(t *testing.T) {
	docs := genevaChart(t).render(t, "--set", "logging.geneva.fluentForwardPort=18130")
	mds := one[*appsv1.Deployment](t, docs, exporter)
	source := one[*appsv1.DaemonSet](t, docs, collector)
	policy := one[*networkingv1.NetworkPolicy](t, docs, exporter)
	require.Equal(t, mds.Namespace, policy.Namespace)
	require.Equal(t, source.Namespace, policy.Namespace)
	require.Equal(t, networkingv1.NetworkPolicySpec{
		PodSelector: *mds.Spec.Selector,
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{PodSelector: source.Spec.Selector}},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt32(18130))}},
		}},
	}, policy.Spec)
}

func TestGenevaScheduling(t *testing.T) {
	docs := genevaChart(t).render(t,
		"--set-json", `controller.tolerations=[{"key":"custom-controller","operator":"Exists"}]`,
		"--set-json", `node.tolerations=[{"key":"custom-node","operator":"Exists"}]`,
		"--set-json", `logging.collector.tolerations=[{"key":"custom-node","operator":"Exists"},{"key":"extra","operator":"Exists"}]`)
	pod := one[*appsv1.DaemonSet](t, docs, collector).Spec.Template.Spec
	var keys []string
	for _, tol := range pod.Tolerations {
		keys = append(keys, tol.Key)
	}
	require.ElementsMatch(t, []string{"custom-controller", "custom-node", "extra"}, keys)

	excludeVirtual := corev1.NodeSelectorRequirement{
		Key: "type", Operator: corev1.NodeSelectorOpNotIn, Values: []string{"virtual-kubelet"},
	}
	nodes := all[*appsv1.DaemonSet](docs, "node")
	require.Len(t, nodes, 3)
	for _, node := range nodes {
		var filters []corev1.NodeSelectorRequirement
		for _, term := range requiredAffinity(t, node.Spec.Template.Spec).NodeSelectorTerms {
			for _, expr := range term.MatchExpressions {
				if expr.Key == "type" {
					filters = append(filters, expr)
				}
			}
		}
		require.Equal(t, []corev1.NodeSelectorRequirement{excludeVirtual}, filters)
	}
	require.Equal(t, &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
		MatchExpressions: []corev1.NodeSelectorRequirement{excludeVirtual},
	}}}, requiredAffinity(t, pod))
}

func requiredAffinity(t *testing.T, pod corev1.PodSpec) *corev1.NodeSelector {
	t.Helper()
	require.NotNil(t, pod.Affinity)
	require.NotNil(t, pod.Affinity.NodeAffinity)
	required := pod.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	require.NotNil(t, required)
	return required
}

func TestGenevaReplicasAndPriority(t *testing.T) {
	c := genevaChart(t)
	for _, tt := range []struct {
		name, namespace, priority string
		replicas                  int32
		flags                     []string
	}{
		{"default", c.namespace, "azurelustre-system.geneva-chart-test-geneva", 2, nil},
		{"single", c.namespace, "azurelustre-system.geneva-chart-test-geneva", 1, []string{"--set", "logging.geneva.replicas=1"}},
		{"reserved prefix", "system-csi", "amlfs-system-csi.geneva-chart-test-geneva", 3, []string{"--set", "logging.geneva.replicas=3"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c.namespace = tt.namespace
			docs := c.render(t, tt.flags...)
			priority := one[*schedulingv1.PriorityClass](t, docs, "geneva")
			require.Equal(t, tt.priority, priority.Name)
			require.Positive(t, priority.Value)
			require.Equal(t, new(corev1.PreemptNever), priority.PreemptionPolicy)
			require.False(t, priority.GlobalDefault)
			mds := one[*appsv1.Deployment](t, docs, exporter)
			require.Equal(t, priority.Name, mds.Spec.Template.Spec.PriorityClassName)
			require.Equal(t, priority.Name, one[*appsv1.DaemonSet](t, docs, collector).Spec.Template.Spec.PriorityClassName)
			require.Equal(t, new(tt.replicas), mds.Spec.Replicas)
			spread := mds.Spec.Template.Spec.TopologySpreadConstraints
			if tt.replicas == 1 {
				require.Nil(t, spread)
			} else {
				require.Len(t, spread, 1)
				require.Equal(t, mds.Spec.Selector, spread[0].LabelSelector)
				require.Equal(t, "kubernetes.io/hostname", spread[0].TopologyKey)
			}
			// Drains must not wait for an exporter replacement.
			budget := one[*policyv1.PodDisruptionBudget](t, docs, "")
			require.NotNil(t, budget.Spec.Selector)
			require.Equal(t, "controller", budget.Spec.Selector.MatchLabels[componentLabel])
		})
	}
}

func emptyDirLimits(t *testing.T, pod corev1.PodSpec) map[string]int64 {
	t.Helper()
	limits := make(map[string]int64)
	for _, v := range pod.Volumes {
		if v.EmptyDir != nil {
			require.NotNil(t, v.EmptyDir.SizeLimit, v.Name)
			limits[v.Name] = v.EmptyDir.SizeLimit.Value()
			require.Positive(t, limits[v.Name], v.Name)
		}
	}
	for _, c := range pod.Containers {
		require.Positive(t, c.Resources.Requests.StorageEphemeral().Value(), c.Name)
		require.Positive(t, c.Resources.Limits.StorageEphemeral().Value(), c.Name)
	}
	return limits
}

func TestGenevaExporterStorage(t *testing.T) {
	docs := genevaChart(t).render(t)
	env := exporterEnv(t, docs)
	pod := one[*appsv1.Deployment](t, docs, exporter).Spec.Template.Spec
	mdsd := pod.Containers[0]
	limits := emptyDirLimits(t, pod)
	var total int64
	for _, limit := range limits {
		total += limit
	}
	require.Less(t, total, mdsd.Resources.Limits.StorageEphemeral().Value())
	var paths []string
	for _, mount := range mdsd.VolumeMounts {
		require.Contains(t, limits, mount.Name)
		require.False(t, mount.ReadOnly)
		paths = append(paths, mount.MountPath)
	}
	require.ElementsMatch(t, []string{
		"/var/run/mdsd", "/geneva/geneva_config", "/geneva/geneva_logs", "/var/opt/microsoft/linuxmonagent",
		"/tmp", "/opt/microsoft/azure-mdsd/bin/GcsConfig", "/etc/mdsd.d", "/etc/logrotate.d",
	}, paths)
	threshold, err := strconv.ParseInt(env["MDSD_BACKPRESSURE_MONITOR_MEMORY_THRESHOLD_IN_MB"].Value, 10, 64)
	require.NoError(t, err)
	require.GreaterOrEqual(t, threshold, int64(100))
	require.Less(t, threshold, mdsd.Resources.Limits.Memory().Value()/(1<<20))
}

func TestGenevaExporterAndAdapter(t *testing.T) {
	docs := genevaChart(t).render(t)
	pod := one[*appsv1.Deployment](t, docs, exporter).Spec.Template.Spec
	require.Len(t, pod.Containers, 1)
	require.Equal(t, &corev1.SecurityContext{
		RunAsUser: new(int64(65532)), RunAsGroup: new(int64(65532)), RunAsNonRoot: new(true),
		ReadOnlyRootFilesystem: new(true), AllowPrivilegeEscalation: new(false),
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}, pod.Containers[0].SecurityContext)
	// Pod-level user settings would also apply to the injected adapter.
	require.Equal(t, &corev1.PodSecurityContext{
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}, pod.SecurityContext)
	require.Len(t, pod.InitContainers, 1)
	adapter := pod.InitContainers[0]
	require.Equal(t, "addon-token-adapter", adapter.Name)
	require.Equal(t, new(corev1.ContainerRestartPolicyAlways), adapter.RestartPolicy)
	require.Equal(t, []string{"/addon-token-adapter"}, adapter.Command)
	require.GreaterOrEqual(t, len(adapter.Args), 2)
	require.Equal(t, []string{"--secret-namespace=kube-system", "--secret-name=extensions-aad-msi-token"}, adapter.Args[:2])
	require.NotNil(t, adapter.LivenessProbe)
	require.NotNil(t, adapter.LivenessProbe.HTTPGet)
	require.Equal(t, intstr.FromInt32(9999), adapter.LivenessProbe.HTTPGet.Port)
	require.NotNil(t, adapter.SecurityContext)
	require.Equal(t, &corev1.Capabilities{
		Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"NET_ADMIN", "NET_RAW"},
	}, adapter.SecurityContext.Capabilities)
}

func TestGenevaShutdownBehavior(t *testing.T) {
	c := genevaChart(t)
	for _, tt := range []struct {
		version string
		preStop corev1.LifecycleHandler
	}{
		{"1.29.0", corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"/bin/sleep", "180"}}}},
		{"1.30.0", corev1.LifecycleHandler{Sleep: &corev1.SleepAction{Seconds: 180}}},
	} {
		t.Run(tt.version, func(t *testing.T) {
			docs := c.render(t, "--kube-version", tt.version)
			pod := one[*appsv1.Deployment](t, docs, exporter).Spec.Template.Spec
			require.Equal(t, new(int64(210)), pod.TerminationGracePeriodSeconds)
			require.Len(t, pod.Containers, 1)
			mdsd := pod.Containers[0]
			require.NotNil(t, mdsd.Lifecycle)
			require.Equal(t, &tt.preStop, mdsd.Lifecycle.PreStop)
			for _, probe := range []*corev1.Probe{mdsd.StartupProbe, mdsd.LivenessProbe} {
				require.NotNil(t, probe)
				require.NotNil(t, probe.TerminationGracePeriodSeconds)
				require.Less(t, *probe.TerminationGracePeriodSeconds, int64(180))
			}
		})
	}
}

func TestGenevaRolloutStrategy(t *testing.T) {
	docs := genevaChart(t).render(t)
	mds := one[*appsv1.Deployment](t, docs, exporter)
	source := one[*appsv1.DaemonSet](t, docs, collector)
	unavailable := intstr.FromString("100%")
	require.Equal(t, appsv1.DeploymentStrategy{
		Type: appsv1.RollingUpdateDeploymentStrategyType,
		RollingUpdate: &appsv1.RollingUpdateDeployment{
			MaxSurge: new(intstr.FromInt32(1)), MaxUnavailable: &unavailable,
		},
	}, mds.Spec.Strategy)
	require.Equal(t, appsv1.DaemonSetUpdateStrategy{
		Type:          appsv1.RollingUpdateDaemonSetStrategyType,
		RollingUpdate: &appsv1.RollingUpdateDaemonSet{MaxUnavailable: &unavailable},
	}, source.Spec.UpdateStrategy)

	// Helm 3 --wait rounds deployment allowances down and DaemonSet allowances up.
	for _, count := range []int{1, 2, 3, 10} {
		exporters, err := intstr.GetScaledValueFromIntOrPercent(mds.Spec.Strategy.RollingUpdate.MaxUnavailable, count, false)
		require.NoError(t, err)
		require.Equal(t, count, exporters)
		collectors, err := intstr.GetScaledValueFromIntOrPercent(source.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable, count, true)
		require.NoError(t, err)
		require.Equal(t, count, collectors)
	}
	controller := one[*appsv1.Deployment](t, docs, "controller")
	require.NotNil(t, controller.Spec.Replicas)
	require.Positive(t, *controller.Spec.Replicas)
	require.Nil(t, controller.Spec.Strategy.RollingUpdate)
	controllerUnavailable, err := intstr.GetScaledValueFromIntOrPercent(new(intstr.FromString("25%")), int(*controller.Spec.Replicas), false)
	require.NoError(t, err)
	require.Zero(t, controllerUnavailable)
}

func TestGenevaRolloutStability(t *testing.T) {
	c := genevaChart(t)
	dir := t.TempDir()
	const version = "0.0.0-geneva-checksum-test"
	out, err := c.helm(t, "package", c.path, "--version", version, "--destination", dir).CombinedOutput()
	require.NoErrorf(t, err, "%s", out)
	packaged := c
	packaged.path = filepath.Join(dir, "azurelustre-csi-driver-"+version+".tgz")
	base, bumped := c.render(t), packaged.render(t)
	for _, docs := range []manifests{base, bumped} {
		for _, doc := range telemetry(docs) {
			require.NotContains(t, doc.GetAnnotations(), "helm.sh/hook")
		}
	}
	require.Equal(t, one[*corev1.ConfigMap](t, base, collector).Data, one[*corev1.ConfigMap](t, bumped, collector).Data)
	require.Equal(t, one[*appsv1.Deployment](t, base, exporter).Spec.Template, one[*appsv1.Deployment](t, bumped, exporter).Spec.Template)
	before := one[*appsv1.DaemonSet](t, base, collector).Spec.Template
	require.Equal(t, before, one[*appsv1.DaemonSet](t, bumped, collector).Spec.Template)
	changed := c.render(t, "--set", "logging.geneva.source=checksum-change")
	after := one[*appsv1.DaemonSet](t, changed, collector).Spec.Template
	require.NotEmpty(t, before.Annotations["checksum/config"])
	require.NotEmpty(t, after.Annotations["checksum/config"])
	require.NotEqual(t, before.Annotations["checksum/config"], after.Annotations["checksum/config"])
}
