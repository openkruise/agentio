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

package inject

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/openkruise/agentio/pkg/clienttrust"
	"github.com/openkruise/agentio/pkg/kube"
	"github.com/openkruise/agentio/pkg/kube/kclient"
)

func TestClientTrustOnlyEndpoint(t *testing.T) {
	wh := newTestWebhook(t, NativeSidecarModeDisabled)
	setClientTrustEnabled(t, wh, true)
	pod := testPod()
	pod.Labels[dataplaneModeLabel] = dataplaneModeSidecar
	pod.Labels[clienttrust.InjectLabel] = "true"
	// A CA-only request must never attempt to render a proxy template.
	pod.Annotations = map[string]string{injectTemplatesAnnotation: "missing-template"}
	raw, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	response := wh.inject(&admissionv1.AdmissionReview{Request: &admissionv1.AdmissionRequest{
		Namespace: pod.Namespace,
		Object:    runtime.RawExtension{Raw: raw},
	}}, "/inject/ca-only")
	if !response.Allowed {
		t.Fatalf("CA-only admission denied: %+v", response.Result)
	}
	patch, err := jsonpatch.DecodePatch(response.Patch)
	if err != nil {
		t.Fatal(err)
	}
	patched, err := patch.Apply(raw)
	if err != nil {
		t.Fatal(err)
	}
	var out corev1.Pod
	if err := json.Unmarshal(patched, &out); err != nil {
		t.Fatal(err)
	}
	if out.Labels[clienttrust.ManagedLabel] != "true" || len(out.Spec.Containers) != 1 ||
		len(out.Spec.InitContainers) != 0 || !reflect.DeepEqual(
		out.Spec.Containers[0].ReadinessProbe,
		pod.Spec.Containers[0].ReadinessProbe,
	) {
		t.Fatalf("CA-only admission changed sidecar/probe state or omitted trust: %+v", out)
	}
}

func TestClientTrustLabels(t *testing.T) {
	const systemPath = "/etc/ssl/certs/ca-certificates.crt"
	for _, tc := range []struct {
		name          string
		namespaceMode string
		podMode       string
		namespace     string
		pod           string
		annotation    string
		disabled      bool
		hostNetwork   bool
		wantCA        bool
		wantSidecar   bool
	}{
		{name: "pod-ca-only", pod: "true", wantCA: true},
		{name: "namespace-ca-only", namespace: "true", wantCA: true},
		{name: "pod-none", namespaceMode: "sidecar", podMode: "none", pod: "true", wantCA: true},
		{name: "pod-ambient", namespaceMode: "sidecar", podMode: "ambient", namespace: "true", wantCA: true},
		{name: "namespace-ambient", namespaceMode: "ambient", pod: "true", wantCA: true},
		{name: "namespace-none", namespaceMode: "none", namespace: "true", wantCA: true},
		{name: "ambient-retains-sidecar-opt-out", namespaceMode: "ambient", podMode: "sidecar", pod: "true", wantCA: true},
		{name: "both-namespace", namespaceMode: "sidecar", namespace: "true", wantCA: true, wantSidecar: true},
		{name: "both-pod", podMode: "sidecar", pod: "true", wantCA: true, wantSidecar: true},
		{name: "pod-ca-overrides-namespace", namespace: "false", pod: "true", wantCA: true},
		{name: "pod-ca-opt-out", namespaceMode: "sidecar", namespace: "true", pod: "false", wantSidecar: true},
		{name: "namespace-ca-opt-out", namespaceMode: "sidecar", namespace: "false", wantSidecar: true},
		{name: "legacy-opt-out", namespace: "true", annotation: "false"},
		{name: "label-over-legacy-opt-out", pod: "true", annotation: "false", wantCA: true},
		{name: "legacy-default", namespaceMode: "sidecar", wantCA: true, wantSidecar: true},
		{name: "unselected"},
		{name: "master-disabled", namespaceMode: "sidecar", pod: "true", disabled: true, wantSidecar: true},
		{name: "ca-only-disabled", pod: "true", disabled: true},
		{name: "host-network-ca-only", namespaceMode: "sidecar", pod: "true", hostNetwork: true, wantCA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "demo", Labels: map[string]string{}}}
			if tc.namespaceMode != "" {
				ns.Labels[dataplaneModeLabel] = tc.namespaceMode
			}
			if tc.namespace != "" {
				ns.Labels[clienttrust.InjectLabel] = tc.namespace
			}
			client := kube.NewFakeClient(ns)
			namespaces := kclient.NewFiltered[*corev1.Namespace](client, kclient.Filter{})
			namespaces.Start(t.Context().Done())
			if !kube.WaitForCacheSync("test namespaces", t.Context().Done(), namespaces.HasSynced) {
				t.Fatal("namespace cache did not sync")
			}
			wh := newTestWebhook(t, NativeSidecarModeDisabled)
			wh.namespaces = namespaces
			setClientTrustConfig(t, wh, map[string]any{
				"enabled":           !tc.disabled,
				"systemBundlePaths": map[string]string{"debian": systemPath},
			})
			pod := testPod()
			pod.Spec.HostNetwork = tc.hostNetwork
			if tc.podMode != "" {
				pod.Labels[dataplaneModeLabel] = tc.podMode
			}
			if tc.pod != "" {
				pod.Labels[clienttrust.InjectLabel] = tc.pod
			}
			pod.Annotations = map[string]string{clienttrust.SystemBundleAnnotation: `{"hello":"debian"}`}
			if tc.annotation != "" {
				pod.Annotations[clienttrust.EnableAnnotation] = tc.annotation
			}
			before := pod.DeepCopy()
			out := injectTestPod(t, wh, pod)
			if got := len(out.Spec.Containers) > len(pod.Spec.Containers); got != tc.wantSidecar {
				t.Fatalf("sidecar=%v, want %v", got, tc.wantSidecar)
			}
			if got := out.Labels[clienttrust.ManagedLabel] == "true"; got != tc.wantCA {
				t.Fatalf("CA=%v, want %v", got, tc.wantCA)
			}
			app := FindContainer("hello", out.Spec.Containers)
			systemMount := slices.ContainsFunc(app.VolumeMounts, func(m corev1.VolumeMount) bool {
				return m.MountPath == systemPath && m.ReadOnly && m.SubPath == "ca-bundle.pem"
			})
			if systemMount != tc.wantCA {
				t.Fatalf("system bundle mount=%v, want %v", systemMount, tc.wantCA)
			}
			count := 0
			for _, variable := range app.Env {
				if variable.Name == clienttrust.BundleEnvName {
					count++
				}
			}
			if (count == 1) != tc.wantCA || count > 1 {
				t.Fatalf("CA environment variable count=%d", count)
			}
			if !tc.wantSidecar {
				withoutCA := out.DeepCopy()
				withoutCA.Spec.Volumes = before.Spec.Volumes
				withoutCA.Spec.Containers[0].Env = before.Spec.Containers[0].Env
				withoutCA.Spec.Containers[0].VolumeMounts = before.Spec.Containers[0].VolumeMounts
				if !reflect.DeepEqual(withoutCA.Spec, before.Spec) {
					t.Fatal("CA-only injection changed the Pod beyond CA volumes, mounts and environment")
				}
				if again := injectTestPod(t, wh, out); !reflect.DeepEqual(again, out) {
					t.Fatal("CA-only injection is not idempotent")
				}
			}
			if !reflect.DeepEqual(pod, before) {
				t.Fatal("mutated the input Pod")
			}
		})
	}
}

func TestClientTrustAdmission(t *testing.T) {
	for _, mode := range []NativeSidecarMode{NativeSidecarModeEnabled, NativeSidecarModeDisabled} {
		t.Run(string(mode), func(t *testing.T) {
			wh := newTestWebhook(t, mode)
			setClientTrustEnabled(t, wh, true)
			pod := testPod()
			pod.Spec.Containers = []corev1.Container{{Name: "app", Image: "app"}, {Name: "metrics", Image: "metrics"}}
			pod.Annotations = map[string]string{clienttrust.IncludeAnnotation: "app*"}
			out := injectTestPod(t, wh, pod)
			for _, c := range out.Spec.Containers {
				if c.Name == "app" && len(c.VolumeMounts) == 0 {
					t.Fatal("missing CA mount")
				}
				if c.Name == "metrics" && len(c.Env) > 0 {
					t.Fatal("selected metrics")
				}
			}
			if out.Labels[clienttrust.ManagedLabel] != "true" {
				t.Fatal("no managed marker")
			}
			pod.Annotations[clienttrust.IncludeAnnotation] = "no-match*"
			response, _ := admitTestPod(t, wh, pod)
			if !response.Allowed || len(response.Warnings) != 1 {
				t.Fatalf("missing no-match warning: %+v", response)
			}
			pod.Annotations[clienttrust.IncludeAnnotation] = "[invalid]"
			response, _ = admitTestPod(t, wh, pod)
			if response.Allowed {
				t.Fatal("invalid pattern accepted")
			}
		})
	}
}

func TestClientTrustInvalidEnablementDiagnostics(t *testing.T) {
	wh := newTestWebhook(t, NativeSidecarModeDisabled)
	setClientTrustEnabled(t, wh, true)
	for _, tc := range []struct {
		name        string
		labels      map[string]string
		annotations map[string]string
	}{
		{name: "legacy-annotation", annotations: map[string]string{clienttrust.EnableAnnotation: "maybe"}},
		{name: "pod-label", labels: map[string]string{clienttrust.InjectLabel: "maybe"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := testPod()
			pod.Labels = tc.labels
			pod.Annotations = tc.annotations
			response, _ := admitTestPod(t, wh, pod)
			if response.Allowed || response.Result == nil ||
				!strings.Contains(response.Result.Message, "client trust injection: ") ||
				!strings.Contains(response.Result.Message, "must be true or false") {
				t.Fatalf("invalid client trust setting lost its admission error context: %+v", response)
			}
		})
	}
}

func TestClientTrustInvalidConfigRetainsLastGood(t *testing.T) {
	withFiles := func(paths ...string) clienttrust.Config {
		var items []corev1.KeyToPath
		for _, file := range paths {
			items = append(items, corev1.KeyToPath{Key: "ca", Path: file})
		}
		return clienttrust.Config{
			Mounts: []clienttrust.Mount{{
				Name:      "custom",
				MountPath: "/trust",
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: "custom"},
					Items:                items,
				},
			}},
			Files: clienttrust.Files{CABundle: "/trust/roots.pem"},
		}
	}
	for name, config := range map[string]any{
		"invalid-boolean": map[string]any{"enabled": "typo"},
		"removed-auto":    map[string]any{"enabled": "auto"},
		"directory-file":  withFiles("roots.pem", "."),
		"child-file":      withFiles("roots.pem", "roots.pem/extra.pem"),
		"parent-file":     withFiles("roots.pem/extra.pem", "roots.pem"),
		"overlapping-mounts": clienttrust.Config{
			Mounts: []clienttrust.Mount{
				{Name: "parent", MountPath: "/trust", ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: "parent"},
					Items:                []corev1.KeyToPath{{Key: "ca", Path: "ca.pem"}},
				}},
				{Name: "child", MountPath: "/trust/nested", ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: "child"},
					Items:                []corev1.KeyToPath{{Key: "ca", Path: "ca.pem"}},
				}},
			},
			Files: clienttrust.Files{CABundle: "/trust/ca.pem"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			wh := newTestWebhook(t, NativeSidecarModeDisabled)
			setClientTrustEnabled(t, wh, true)
			original := injectTestPod(t, wh, testPod())
			before := wh.ClientTrustConfiguration().Get()
			values := map[string]any{}
			if err := json.Unmarshal([]byte(wh.valuesConfig.raw), &values); err != nil {
				t.Fatal(err)
			}
			values["clientTrust"] = config
			raw, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			if err := wh.UpdateConfig(wh.config, string(raw)); err == nil {
				t.Fatal("accepted bad config")
			}
			after := wh.ClientTrustConfiguration().Get()
			if !reflect.DeepEqual(after, before) {
				t.Fatal("lost last valid config")
			}
			if pod := injectTestPod(t, wh, testPod()); !reflect.DeepEqual(pod, original) {
				t.Fatal("invalid update changed subsequent Pod injection")
			}
		})
	}
}

func TestClientTrustSupportedTemplates(t *testing.T) {
	for _, tc := range []struct {
		name        string
		defaults    []string
		selected    string
		podOverride string
		want        bool
		label       bool
	}{
		{"ztunnel-default", []string{"ztunnel"}, "", "", true, false},
		{"ztunnel-pod-selection", []string{"custom-proxy"}, "ztunnel", "", true, false},
		{"alias", []string{"client"}, "", "", true, false},
		{"selected-alias", []string{"custom-proxy"}, "client", "", true, false},
		{"multiple-templates", []string{"ztunnel", "extra"}, "", "", true, false},
		{"selected-multiple-templates", []string{"custom-proxy"}, "extra,ztunnel", "", true, false},
		{"custom-default", []string{"custom-proxy"}, "", "true", false, false},
		{"custom-pod-selection", []string{"ztunnel"}, "custom-proxy", "true", false, false},
		{"custom-alias", []string{"custom-client"}, "", "true", false, false},
		{"gateway", []string{"egress-gateway"}, "", "true", false, false},
		{"agentgateway", []string{"agentgateway"}, "", "true", false, false},
		{"pod-opt-out", []string{"ztunnel"}, "", "false", false, false},
		{"custom-label", []string{"custom-proxy"}, "", "", true, true},
		{"gateway-label", []string{"egress-gateway"}, "", "", true, true},
		{"agentgateway-label", []string{"agentgateway"}, "", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wh := newTestWebhook(t, NativeSidecarModeDisabled)
			raw, err := json.Marshal(map[string]any{
				"policy": "enabled", "defaultTemplates": tc.defaults,
				"templates": map[string]string{
					"ztunnel": wh.config.RawTemplates["ztunnel"], "custom-proxy": wh.config.RawTemplates["ztunnel"],
					"extra": "spec: {}", "egress-gateway": "spec: {}", "agentgateway": "spec: {}",
				},
				"aliases": map[string][]string{
					"client":        {"ztunnel", "extra"},
					"custom-client": {"custom-proxy", "extra"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			config, err := UnmarshalConfig(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err = wh.UpdateConfig(&config, wh.valuesConfig.raw); err != nil {
				t.Fatal(err)
			}
			setClientTrustEnabled(t, wh, true)
			pod := testPod()
			pod.Annotations = map[string]string{}
			if tc.selected != "" {
				pod.Annotations[injectTemplatesAnnotation] = tc.selected
			}
			if tc.podOverride != "" {
				pod.Annotations[clienttrust.EnableAnnotation] = tc.podOverride
			}
			if tc.label {
				pod.Labels[clienttrust.InjectLabel] = "true"
			}
			out := injectTestPod(t, wh, pod)
			app := FindContainer("hello", out.Spec.Containers)
			count := 0
			for _, variable := range app.Env {
				if variable.Name == clienttrust.BundleEnvName {
					count++
				}
			}
			wantCount := 0
			if tc.want {
				wantCount = 1
			}
			if count != wantCount || (out.Labels[clienttrust.ManagedLabel] == "true") != tc.want {
				t.Fatalf("bundle count=%d, managed=%q, want=%v", count, out.Labels[clienttrust.ManagedLabel], tc.want)
			}
		})
	}
}

func setClientTrustEnabled(t *testing.T, wh *Webhook, enabled bool) {
	t.Helper()
	setClientTrustConfig(t, wh, map[string]any{"enabled": enabled})
}

func setClientTrustConfig(t *testing.T, wh *Webhook, config map[string]any) {
	t.Helper()
	values := map[string]any{}
	if err := json.Unmarshal([]byte(wh.valuesConfig.raw), &values); err != nil {
		t.Fatal(err)
	}
	values["clientTrust"] = config
	raw, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	if err := wh.UpdateConfig(wh.config, string(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestClientTrustExplicitEnablement(t *testing.T) {
	wh := newTestWebhook(t, NativeSidecarModeDisabled)
	assertTrust := func(want bool) {
		t.Helper()
		out := injectTestPod(t, wh, testPod())
		if got := out.Labels[clienttrust.ManagedLabel] == "true"; got != want {
			t.Fatalf("client trust=%v, want %v", got, want)
		}
	}
	// Admission needs only explicit configuration, without any Gateway source.
	assertTrust(false)
	for _, enabled := range []bool{true, false, true} {
		setClientTrustEnabled(t, wh, enabled)
		assertTrust(enabled)
	}
}

func TestClientTrustConfigurationRevision(t *testing.T) {
	wh := newTestWebhook(t, NativeSidecarModeDisabled)
	setClientTrustEnabled(t, wh, true)
	before := wh.ClientTrustConfiguration().Get()
	values := map[string]any{}
	if err := json.Unmarshal([]byte(wh.valuesConfig.raw), &values); err != nil {
		t.Fatal(err)
	}
	values["clientTrustBundle"] = map[string]any{"target": map[string]any{"configMapName": "new-client-ca", "key": "roots.pem"}}
	raw, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	if err := wh.UpdateConfig(wh.config, string(raw)); err != nil {
		t.Fatal(err)
	}
	after := wh.ClientTrustConfiguration().Get()
	if after.Bundle.Target.ConfigMapName != "new-client-ca" {
		t.Fatal("new revision did not publish its target")
	}
	if before.Bundle.Target.ConfigMapName != "agentio-client-ca" {
		t.Fatal("configuration update mutated the previous snapshot")
	}
	// New admissions must mount the same target published to the distributor.
	pod := injectTestPod(t, wh, testPod())
	found := false
	for _, volume := range pod.Spec.Volumes {
		if volume.ConfigMap != nil && volume.ConfigMap.Name == "new-client-ca" {
			found = true
			if !reflect.DeepEqual(volume.ConfigMap.Items, []corev1.KeyToPath{{Key: "roots.pem", Path: "roots.pem"}}) {
				t.Fatalf("injected bundle keys = %v", volume.ConfigMap.Items)
			}
		}
	}
	if !found {
		t.Fatal("new admission did not mount the updated bundle")
	}
	for _, env := range FindContainer("hello", pod.Spec.Containers).Env {
		if env.Name == clienttrust.BundleEnvName {
			if env.Value != "/etc/agentio/client-ca/roots.pem" {
				t.Fatalf("injected bundle path = %q", env.Value)
			}
			return
		}
	}
	t.Fatal("new admission is missing the bundle environment variable")
}
