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

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

func TestReadOnlyAdminDeployment(t *testing.T) {
	const roleName = "agentio-admin-agentio-system"
	if slices.Contains(objectNamesByKind(t, renderAgentio(t), "ClusterRole"), roleName) {
		t.Fatal("default installation created the optional workbench role")
	}
	requireRenderError(t, "admin.passwordSecret", "--set", "admin.enabled=true")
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
