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
	"strings"
	"testing"
)

func TestEPEProfileSource(t *testing.T) {
	for _, tc := range []struct {
		values       string
		source       string
		sandboxWatch bool
	}{
		{"sandbox.enabled=true", "xds", false},
		{"epe.securityProfileSource=xds", "xds", false},
		{"epe.securityProfileSource=kubernetes", "kubernetes", false},
		{"epe.securityProfileSource=kubernetes,sandbox.enabled=true", "kubernetes", true},
	} {
		t.Run(tc.values, func(t *testing.T) {
			output := renderAgentio(t, "--set", "epe.mode=managed,"+tc.values,
				"--show-only", "templates/epe/deployment.yaml", "--show-only", "templates/epe/rbac.yaml")
			requireContains(t, output, "--security-profile-source="+tc.source, "--profile-deletion-grace-period=60s",
				`resources: ["configmaps"]`)
			for _, resource := range []string{"securityprofiles", "globalsecurityprofiles", "customresourcedefinitions"} {
				if strings.Contains(output, `"`+resource+`"`) != (tc.source == "kubernetes") {
					t.Errorf("unexpected EPE access to %s for %s", resource, tc.source)
				}
			}
			if strings.Contains(output, `resources: ["sandboxes"]`) != tc.sandboxWatch {
				t.Errorf("EPE Sandbox watch permission should be %t", tc.sandboxWatch)
			}
		})
	}
	if _, err := helmTemplate(
		t,
		"--set",
		"epe.mode=managed",
		"--set",
		"epe.securityProfileSource=invalid",
	); err == nil {
		t.Fatal("invalid profile source accepted")
	}
}
