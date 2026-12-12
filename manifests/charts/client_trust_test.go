// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package charts_test

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"

	"github.com/openkruise/agentio/pkg/clienttrust"
	"github.com/openkruise/agentio/pkg/inject"
)

func TestIstioAmbientPreset(t *testing.T) {
	manifest := renderAgentio(t,
		"--namespace", "agentio-istio-system",
		"--kube-version", "1.33.0",
		"--values", "../examples/istio-ambient/agentio-values.yaml",
	)
	if got := objectNamesByKind(t, manifest, "DaemonSet"); len(got) != 0 {
		t.Fatalf("Istio preset must retain external traffic capture, got %v", got)
	}
	if got := objectNamesByKind(t, manifest, "Deployment"); !reflect.DeepEqual(
		got,
		[]string{"agentio-epe", "agentiod"},
	) {
		t.Fatalf("Istio preset Deployments=%v", got)
	}
	webhookFound, configFound := false, false
	for document := range strings.SplitSeq(manifest, "\n---") {
		var object renderedObject
		if err := yaml.Unmarshal([]byte(document), &object); err != nil {
			t.Fatal(err)
		}
		switch {
		case object.Kind == "MutatingWebhookConfiguration":
			webhookFound = true
			var configuration admissionregistrationv1.MutatingWebhookConfiguration
			if err := yaml.Unmarshal([]byte(document), &configuration); err != nil {
				t.Fatal(err)
			}
			if len(configuration.Webhooks) != 2 {
				t.Fatalf("ambient CA admission must have exactly two selectors: %+v", configuration.Webhooks)
			}
			for _, webhook := range configuration.Webhooks {
				if webhook.ClientConfig.Service == nil || webhook.ClientConfig.Service.Path == nil ||
					*webhook.ClientConfig.Service.Path != "/inject/ca-only" {
					t.Fatalf("ambient preset can invoke proxy injection: %+v", webhook)
				}
			}
		case object.Kind == "ConfigMap" && object.Metadata.Name == "agentio-sidecar-injector":
			configFound = true
			var cm corev1.ConfigMap
			if err := yaml.Unmarshal([]byte(document), &cm); err != nil {
				t.Fatal(err)
			}
			var values map[string]any
			if err := yaml.Unmarshal([]byte(cm.Data["values"]), &values); err != nil {
				t.Fatal(err)
			}
			settings, err := clienttrust.Parse(values)
			if err != nil {
				t.Fatal(err)
			}
			if !settings.Client.Enabled || !slices.Contains(settings.Client.Containers.Exclude, "istio-proxy") {
				t.Fatalf("Istio client trust settings=%+v", settings.Client)
			}
		}
	}
	if !webhookFound || !configFound {
		t.Fatal("Istio preset is missing its CA injection configuration")
	}
	workloads, err := os.ReadFile("../examples/istio-ambient/workloads.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(workloads), clienttrust.InjectLabel+": \"true\"") {
		t.Fatal("example client is not enrolled for CA injection")
	}
	requireContains(t, manifest,
		"name: AGENTIO_ENABLE_CLIENT_TRUST_DISTRIBUTOR\n              value: \"true\"",
		"name: AGENTIO_ENABLE_SIDECAR_INJECTOR\n              value: \"true\"",
		"resources: [\"mutatingwebhookconfigurations\"]",
	)
}

func TestClientTrustWebhookSelection(t *testing.T) {
	const dataplaneLabel = "agentio.kruise.io/dataplane-mode"
	for _, enabled := range []bool{false, true} {
		manifest := renderAgentio(
			t,
			"--set", "profile=sidecar",
			"--set", "agentiod.injector.clientTrust.enabled="+strconv.FormatBool(enabled),
		)
		var webhooks []admissionregistrationv1.MutatingWebhook
		for document := range strings.SplitSeq(manifest, "\n---") {
			var configuration admissionregistrationv1.MutatingWebhookConfiguration
			if err := yaml.Unmarshal([]byte(document), &configuration); err != nil {
				t.Fatal(err)
			}
			if configuration.Kind == "MutatingWebhookConfiguration" {
				webhooks = configuration.Webhooks
			}
		}
		wantWebhooks := 2
		if enabled {
			wantWebhooks = 4
		}
		if len(webhooks) != wantWebhooks {
			t.Fatalf("enabled=%v: %d webhooks, want %d", enabled, len(webhooks), wantWebhooks)
		}
		for _, namespaceMode := range []string{"", "sidecar", "ambient", "none"} {
			for _, podMode := range []string{"", "sidecar", "ambient", "none"} {
				for _, namespaceCA := range []string{"", "true", "false"} {
					for _, podCA := range []string{"", "true", "false"} {
						namespace, pod := labels.Set{}, labels.Set{}
						for key, value := range map[string]string{dataplaneLabel: namespaceMode, clienttrust.InjectLabel: namespaceCA} {
							if value != "" {
								namespace[key] = value
							}
						}
						for key, value := range map[string]string{dataplaneLabel: podMode, clienttrust.InjectLabel: podCA} {
							if value != "" {
								pod[key] = value
							}
						}
						matches := 0
						for _, webhook := range webhooks {
							nsSelector, err := metav1.LabelSelectorAsSelector(webhook.NamespaceSelector)
							if err != nil {
								t.Fatal(err)
							}
							podSelector, err := metav1.LabelSelectorAsSelector(webhook.ObjectSelector)
							if err != nil {
								t.Fatal(err)
							}
							if nsSelector.Matches(namespace) && podSelector.Matches(pod) {
								matches++
							}
						}
						want := 0
						sidecar := namespaceMode == "sidecar" && podMode != "none" && podMode != "ambient" ||
							namespaceMode == "" && podMode == "sidecar"
						if sidecar || enabled && (namespaceCA == "true" || podCA == "true") {
							want = 1
						}
						if matches != want {
							t.Fatalf(
								"enabled=%v, namespace=%v, pod=%v: matched %d webhooks, want %d",
								enabled, namespace, pod, matches, want,
							)
						}
					}
				}
			}
		}
	}
}

func TestClientTrustChartContract(t *testing.T) {
	const systemPath = "/etc/ssl/certs/ca-certificates.crt"
	manifest := renderAgentio(t, "--set", "profile=sidecar", "--set", "agentiod.injector.clientTrust.enabled=true",
		"--set", "agentiod.injector.clientTrust.systemBundlePaths.debian="+systemPath)
	foundDeployment, foundConfig := false, false
	for _, document := range bytes.Split([]byte(manifest), []byte("\n---")) {
		var object renderedObject
		if err := yaml.Unmarshal(document, &object); err != nil {
			t.Fatal(err)
		}
		if object.Kind == "Deployment" && object.Metadata.Name == "agentiod" {
			foundDeployment = true
			var deploy appsv1.Deployment
			if err := yaml.Unmarshal(document, &deploy); err != nil {
				t.Fatal(err)
			}
			spec := deploy.Spec.Template.Spec
			if len(spec.InitContainers) != 0 || len(spec.Volumes) != 0 || len(spec.Containers[0].VolumeMounts) != 0 {
				t.Fatal("public CA package must be built into the Agentiod image")
			}
		}
		if object.Kind == "ConfigMap" && object.Metadata.Name == "agentio-sidecar-injector" {
			foundConfig = true
			var cm corev1.ConfigMap
			if err := yaml.Unmarshal(document, &cm); err != nil {
				t.Fatal(err)
			}
			config, err := inject.UnmarshalConfig([]byte(cm.Data["config"]))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(config.DefaultTemplates, []string{"ztunnel"}) {
				t.Fatal("client trust requires the ztunnel template")
			}
			values := map[string]any{}
			if err = yaml.Unmarshal([]byte(cm.Data["values"]), &values); err != nil {
				t.Fatal(err)
			}
			settings, err := clienttrust.Parse(values)
			if err != nil {
				t.Fatal(err)
			}
			if settings.Client.SystemBundlePaths["debian"] != systemPath {
				t.Fatalf("system bundle presets = %v", settings.Client.SystemBundlePaths)
			}
			if !settings.Client.Enabled || !reflect.DeepEqual(settings.Client.Env, []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE"}) {
				t.Fatal("incorrect defaults")
			}
		}
	}
	if !foundDeployment || !foundConfig {
		t.Fatal("missing chart resources")
	}
}

func TestClientTrustChartRejectsInvalidConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"--set", "agentiod.injector.clientTrust.enabled=invalid"},
		{"--set", "agentiod.injector.clientTrust.enabled=auto"},
		{"--set-string", "agentiod.injector.clientTrust.enabled=true"},
		{"--set-string", "agentiod.injector.clientTrust.enabled=false"},
		{"--set", "agentiod.injector.clientTrust.presets.python=true"},
		{"--set", "agentiod.injector.clientTrust.systemBundlePaths.debian=relative.pem"},
		{"--set", "agentiod.injector.clientTrust.systemBundlePaths.debian=/etc/../ca.pem"},
		{"--set-json", `agentiod.injector.clientTrust.systemBundlePaths={"/ca.pem":"/etc/ca.pem"}`},
		{"--set-json", `agentiod.injector.clientTrust.env=[{"name":"SSL_CERT_FILE","value":"/ca.pem"}]`},
		{"--set-json", `agentiod.injector.clientTrust.env=[{"name":"SSL_CERT_FILE","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}}]`},
		{"--set-json", `agentiod.injector.clientTrust.env=["SSL_CERT_FILE","SSL_CERT_FILE"]`},
		{"--set-json", `agentiod.injector.clientTrust.env=["BAD=NAME"]`},
		{"--set-json", `agentiod.injector.clientTrust.containers.include=["app?"]`},
		{"--set-json", `agentiod.clientTrustBundle.sources=[{"defaultCAs":true,"agentioMITM":true}]`},
		{"--set-json", `agentiod.injector.clientTrust.mounts=[{"name":"ca","mountPath":"/ca","secret":{"secretName":"ca"}}]`},
	} {
		if output, err := helmTemplate(t, args...); err == nil {
			t.Fatalf("invalid config rendered: %v\n%s", args, output)
		}
	}
}

func TestClientTrustChartEnvListReplacement(t *testing.T) {
	for _, names := range [][]string{{"CUSTOM_CA_FILE"}, {}} {
		raw, err := json.Marshal(names)
		if err != nil {
			t.Fatal(err)
		}
		manifest := renderAgentio(t, "--set", "profile=sidecar", "--set", "agentiod.injector.clientTrust.enabled=true", "--set-json", "agentiod.injector.clientTrust.env="+string(raw))
		found := false
		for _, document := range bytes.Split([]byte(manifest), []byte("\n---")) {
			var cm corev1.ConfigMap
			if err = yaml.Unmarshal(document, &cm); err != nil || cm.Kind != "ConfigMap" || cm.Name != "agentio-sidecar-injector" {
				continue
			}
			found = true
			var values map[string]any
			if err = yaml.Unmarshal([]byte(cm.Data["values"]), &values); err != nil {
				t.Fatal(err)
			}
			settings, err := clienttrust.Parse(values)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(settings.Client.Env, names) {
				t.Fatalf("Helm did not replace defaults: got %v want %v", settings.Client.Env, names)
			}
			if !settings.Client.Enabled {
				t.Fatal("explicit client trust enablement was lost")
			}
		}
		if !found {
			t.Fatal("missing injector values")
		}
	}
}

func TestClientTrustSecretWatchPermissions(t *testing.T) {
	// References keep their namespace; configuring another source must not grant new privileges.
	manifest := renderAgentio(t, "--set", "profile=sidecar", "--set", "agentiod.injector.clientTrust.enabled=true", "--set-json", `agentiod.clientTrustBundle.sources=[{"secret":{"namespace":"agentio-system","name":"roots","key":"ca.crt"}},{"secret":{"namespace":"company-ca","name":"external-roots","key":"ca.crt"}}]`)
	foundRole, foundBinding, foundClusterRole := false, false, false
	for _, document := range bytes.Split([]byte(manifest), []byte("\n---")) {
		var object renderedObject
		if err := yaml.Unmarshal(document, &object); err != nil {
			t.Fatal(err)
		}
		if (object.Kind == "Role" || object.Kind == "RoleBinding") && strings.Contains(object.Metadata.Name, "client-ca-") {
			t.Fatalf("CA source added RBAC: %s %s", object.Kind, object.Metadata.Name)
		}
		switch {
		case object.Kind == "Role" && object.Metadata.Name == "agentiod":
			var role rbacv1.Role
			if err := yaml.Unmarshal(document, &role); err != nil {
				t.Fatal(err)
			}
			if role.Namespace != "agentio-system" {
				t.Fatalf("agentiod Role is outside the system namespace: %s", role.Namespace)
			}
			for _, rule := range role.Rules {
				if slices.Contains(rule.Resources, "secrets") && slices.Contains(rule.Verbs, "get") && slices.Contains(rule.Verbs, "list") && slices.Contains(rule.Verbs, "watch") {
					foundRole = true
				}
			}
		case object.Kind == "RoleBinding" && object.Metadata.Name == "agentiod":
			var binding rbacv1.RoleBinding
			if err := yaml.Unmarshal(document, &binding); err != nil {
				t.Fatal(err)
			}
			foundBinding = binding.Namespace == "agentio-system" && binding.RoleRef.Kind == "Role" && binding.RoleRef.Name == "agentiod" &&
				len(binding.Subjects) == 1 && binding.Subjects[0].Kind == "ServiceAccount" && binding.Subjects[0].Name == "agentiod" && binding.Subjects[0].Namespace == "agentio-system"
		case object.Kind == "ClusterRole" && object.Metadata.Name == "agentiod-agentio-system":
			var role rbacv1.ClusterRole
			if err := yaml.Unmarshal(document, &role); err != nil {
				t.Fatal(err)
			}
			foundClusterRole = true
			for _, rule := range role.Rules {
				if slices.Contains(rule.Resources, "secrets") || slices.Contains(rule.Resources, "*") {
					t.Fatalf("agentiod received cluster-wide Secret permissions: %+v", rule)
				}
			}
		}
	}
	if !foundRole || !foundBinding || !foundClusterRole {
		t.Fatalf("missing existing agentiod RBAC: role=%v, binding=%v, clusterRole=%v", foundRole, foundBinding, foundClusterRole)
	}
}

func TestClientTrustMasterSwitch(t *testing.T) {
	for _, tc := range []struct {
		name        string
		profile     string
		sources     string
		enabled     bool
		wantEnabled bool
	}{
		{name: "default-disabled", profile: "sidecar"},
		{name: "enabled", profile: "sidecar", enabled: true, wantEnabled: true},
		{name: "ambient", profile: "ambient", enabled: true, wantEnabled: true},
		{
			name:        "mitm-only",
			profile:     "sidecar",
			sources:     `[{"agentioMITM":true}]`,
			enabled:     true,
			wantEnabled: true,
		},
		{
			name:    "private-sources",
			profile: "sidecar",
			sources: `[
  {"secret":{"namespace":"company-ca","name":"roots","key":"ca.crt"}},
  {"configMap":{"namespace":"company-ca","name":"extra-roots","key":"ca.crt"}}
]`,
			enabled:     true,
			wantEnabled: true,
		},
		{
			name:    "public-source-last",
			profile: "sidecar",
			sources: `[
  {"secret":{"namespace":"company-ca","name":"roots","key":"ca.crt"}},
  {"defaultCAs":true}
]`,
			enabled:     true,
			wantEnabled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--set", "profile=" + tc.profile}
			if tc.sources != "" {
				args = append(args, "--set-json", "agentiod.clientTrustBundle.sources="+tc.sources)
			}
			if tc.enabled {
				args = append(args, "--set", "agentiod.injector.clientTrust.enabled=true")
			}
			manifest := renderAgentio(t, args...)
			found, role, binding := false, false, false
			for _, document := range bytes.Split([]byte(manifest), []byte("\n---")) {
				var object renderedObject
				if err := yaml.Unmarshal(document, &object); err != nil {
					t.Fatal(err)
				}
				role = role || object.Kind == "Role" && strings.Contains(object.Metadata.Name, "client-ca-")
				binding = binding || object.Kind == "RoleBinding" && strings.Contains(object.Metadata.Name, "client-ca-")
				if object.Kind != "Deployment" || object.Metadata.Name != "agentiod" {
					continue
				}
				found = true
				var deployment appsv1.Deployment
				if err := yaml.Unmarshal(document, &deployment); err != nil {
					t.Fatal(err)
				}
				spec := deployment.Spec.Template.Spec
				flagCount, packageEnvCount := 0, 0
				for _, variable := range spec.Containers[0].Env {
					if variable.Name == "AGENTIO_ENABLE_CLIENT_TRUST_DISTRIBUTOR" {
						flagCount++
						if variable.Value != strconv.FormatBool(tc.wantEnabled) {
							t.Fatalf("process gate=%s, want=%v", variable.Value, tc.wantEnabled)
						}
					}
					if variable.Name == "AGENTIO_CLIENT_TRUST_PACKAGE_PATH" {
						packageEnvCount++
					}
				}
				if flagCount != 1 ||
					packageEnvCount != 0 ||
					len(spec.InitContainers) != 0 ||
					len(spec.Volumes) != 0 ||
					len(spec.Containers[0].VolumeMounts) != 0 {
					t.Fatalf("inconsistent process gate or package resources: %+v", spec)
				}
			}
			if !found || role || binding {
				t.Fatalf("deployment=%v, source role=%v, binding=%v, enabled=%v", found, role, binding, tc.wantEnabled)
			}
		})
	}
}
