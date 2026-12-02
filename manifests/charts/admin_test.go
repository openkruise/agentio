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
