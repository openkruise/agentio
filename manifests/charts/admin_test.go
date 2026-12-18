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
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

func TestReadOnlyAdminDeployment(t *testing.T) {
	const roleName = "agentio-admin-agentio-system"
	// Older releases upgraded with --reuse-values can have no admin section.
	for _, args := range [][]string{nil, {"--set", "admin=null"}} {
		disabled := renderAgentio(t, args...)
		if slices.Contains(objectNamesByKind(t, disabled, "ClusterRole"), roleName) {
			t.Fatal("disabled workbench created its role")
		}
		if slices.Contains(objectNamesByKind(t, disabled, "Secret"), "test-admin-password") {
			t.Fatal("disabled workbench created a password")
		}
	}
	manifest := renderAgentio(
		t,
		"--set",
		"admin.enabled=true,admin.passwordSecret=workbench-login",
		"--show-only",
		"templates/admin/rbac.yaml",
	)
	for doc := range strings.SplitSeq(manifest, "\n---") {
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil {
			t.Fatal(err)
		}
		if role.Kind != "ClusterRole" {
			continue
		}
		if role.Name != roleName || len(role.Rules) == 0 {
			t.Fatalf("unexpected role %q", role.Name)
		}
		for _, rule := range role.Rules {
			for _, verb := range rule.Verbs {
				if verb != "get" && verb != "list" {
					t.Errorf("write permission %q", verb)
				}
			}
			for _, resource := range rule.Resources {
				if resource == "*" || resource == "secrets" {
					t.Errorf("unexpected resource access %q", resource)
				}
			}
		}
		return
	}
	t.Fatal("workbench role was not rendered")
}

func TestAdminObservation(t *testing.T) {
	const enabled = "admin.enabled=true,admin.passwordSecret=workbench-login"
	workbench := renderAgentio(t, "--set", enabled+",epe.nameOverride=filters", "--show-only",
		"templates/admin/workbench.yaml")
	requireContains(t, workbench, "--epe-name=filters")
	for _, extra := range []string{"", ",admin.metrics.backend=direct"} {
		manifest := renderAgentio(t, "--set", enabled+extra, "--show-only", "templates/admin/rbac.yaml")
		requireContains(t, manifest, "name: agentio-admin-services", "kind: RoleBinding",
			"resources: [\"services\"]", "resources: [\"endpointslices\"]")
		if strings.Contains(manifest, "pods/log") {
			t.Fatal("Pod logs access granted without opt-in")
		}
	}
	const both = enabled + ",admin.metrics.backend=direct,admin.logs.backend=podLogs,admin.logs.tailLines=100," +
		"admin.metrics.interval=20s,admin.metrics.retention=30m,epe.nameOverride=filters"
	manifest := renderAgentio(t, "--set", both, "--show-only", "templates/admin/workbench.yaml")
	requireContains(
		t,
		manifest,
		"--metrics-backend=direct",
		"--metrics-interval=20s",
		"--metrics-retention=30m",
		"--logs-backend=podLogs",
		"--logs-tail-lines=100",
		"--logs-max-pods=8",
		"--logs-max-bytes=4194304",
		"--epe-name=filters",
	)
	rbac := renderAgentio(t, "--set", both, "--show-only", "templates/admin/rbac.yaml")
	requireContains(t, rbac, "kind: RoleBinding", "name: agentio-admin-logs")
	for doc := range strings.SplitSeq(rbac, "\n---") {
		if !strings.Contains(doc, "pods/log") {
			continue
		}
		var role rbacv1.Role
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil {
			t.Fatal(err)
		}
		if role.Kind != "Role" || role.Namespace != "agentio-system" || len(role.Rules) != 1 ||
			!slices.Equal(
				role.Rules[0].Resources,
				[]string{"pods/log"},
			) || !slices.Equal(role.Rules[0].Verbs, []string{"get"}) {
			t.Fatalf("unexpected logs role %+v", role)
		}
		return
	}
	t.Fatal("expected a namespaced logs role")
}

func TestExternalObservation(t *testing.T) {
	const config = "admin.enabled=true,admin.metrics.backend=prometheus,admin.metrics.prometheus.url=https://metrics.test," +
		"admin.metrics.prometheus.tokenSecret=prom-token,admin.logs.backend=sls,admin.logs.sls.endpoint=https://project.test," +
		"admin.logs.sls.region=cn-hangzhou,admin.logs.sls.logstore=access,admin.logs.sls.credentialsSecret=reader"
	manifest := renderAgentio(t, "--set", config, "--show-only", "templates/admin/workbench.yaml")
	requireContains(
		t,
		manifest,
		"--metrics-backend=prometheus",
		"--metrics-interval=30s",
		"--prometheus-url=https://metrics.test",
		"--prometheus-token-file=/var/run/agentio-prometheus/token",
		"--logs-backend=sls",
		"--sls-region=cn-hangzhou",
		"--sls-credentials-file=/var/run/agentio-sls/credentials.json",
		"key: credentials.json",
		"key: token",
		"memory: 512Mi",
	)
	rbac := renderAgentio(t, "--set", config, "--show-only", "templates/admin/rbac.yaml")
	if strings.Contains(rbac, "pods/log") {
		t.Fatal("external logs granted Pod log access")
	}
}

func TestARMSObservation(t *testing.T) {
	const args = "admin.enabled=true,admin.metrics.backend=prometheus,admin.metrics.prometheus.url=https://metrics.test," +
		"admin.metrics.prometheus.credentialsSecret=arms-reader"
	manifest := renderAgentio(t, "--set", args, "--show-only", "templates/admin/workbench.yaml")
	requireContains(
		t,
		manifest,
		`secretName: "arms-reader"`,
		"key: credentials.json",
		"mountPath: /var/run/agentio-prometheus",
		"--prometheus-credentials-file=/var/run/agentio-prometheus/credentials.json",
	)
	if strings.Contains(manifest, "--prometheus-token-file") {
		t.Fatal("unexpected bearer token")
	}
	requireRenderError(
		t,
		"tokenSecret or credentialsSecret",
		"--set",
		args+",admin.metrics.prometheus.tokenSecret=token",
	)
}

func TestAdminPasswordSecret(t *testing.T) {
	const name = "test-admin-password"
	generated := renderAgentio(t, "--set", "admin.enabled=true", "--show-only", "templates/admin/password-secret.yaml")
	var secret corev1.Secret
	if err := yaml.Unmarshal([]byte(generated), &secret); err != nil {
		t.Fatal(err)
	}
	if secret.Name != name || secret.Namespace != "agentio-system" || len(secret.Data["password"]) != 32 ||
		secret.Annotations["helm.sh/resource-policy"] != "keep" {
		t.Fatal("expected a retained workbench Secret with a generated password")
	}
	workbench := renderAgentio(t, "--set", "admin.enabled=true", "--show-only", "templates/admin/workbench.yaml")
	requireContains(t, workbench, `secretName: "test-admin-password"`)

	external := renderAgentio(t, "--set", "admin.enabled=true,admin.passwordSecret=workbench-login")
	requireContains(t, external, `secretName: "workbench-login"`)
	for _, secretName := range objectNamesByKind(t, external, "Secret") {
		if secretName == name || secretName == "workbench-login" {
			t.Errorf("unexpected chart-managed Secret %q for an external password", secretName)
		}
	}
}
