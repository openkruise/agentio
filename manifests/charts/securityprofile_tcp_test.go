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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/config"
)

func TestProtectedBackends(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want map[string][]int32
	}{
		{
			name: "managed",
			args: []string{
				"--set", "agentiod.policyPool.enabled=true,agentiod.mitm.crlOrigin=http://crl.example",
				"--set", "agentiod.fullnameOverride=control,egressGateway.enabled=true,epe.mode=managed",
			},
			want: map[string][]int32{
				"agentio-system/control":        nil,
				"agentio-system/control-policy": nil,
				"agentio-system/control-crl":    {80},
				"agentio-system/agentio-epe":    nil,
			},
		},
		{
			name: "disabled EPE",
			args: []string{"--set", "epe.mode=disabled"},
			want: map[string][]int32{"agentio-system/agentiod": nil},
		},
		{
			name: "replace",
			args: []string{"--set-json", `agentiod.config.values.protectedBackends=[{"kind":"Service","namespace":"team","name":"credentials"}]`},
			want: map[string][]int32{"team/credentials": nil},
		},
		{name: "clear", args: []string{"--set-json", "agentiod.config.values.protectedBackends=[]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(tc.args, "--show-only", "templates/agentiod/configmaps.yaml")
			manifest := renderAgentio(t, args...)
			var cm corev1.ConfigMap
			if err := yaml.Unmarshal([]byte(strings.Split(manifest, "\n---")[0]), &cm); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Apply(cm.Data["config"], &configv1.AgentioConfig{})
			if err != nil {
				t.Fatal(err)
			}
			for _, backend := range cfg.ProtectedBackends {
				key := backend.Namespace + "/" + backend.Name
				ports, found := tc.want[key]
				if !found || backend.Kind != "Service" || !slices.Equal(backend.AllowPorts, ports) {
					t.Errorf("unexpected protected backend: %v", backend)
				}
				delete(tc.want, key)
			}
			if len(tc.want) > 0 {
				t.Errorf("missing protected Services: %v", tc.want)
			}
		})
	}
}

func TestSecurityProfileCRDsPreserveTCPRules(t *testing.T) {
	for _, chart := range []string{"agentio", "agentio/integrations/openkruise/sandbox-manager/files/agentio"} {
		for _, name := range []string{"securityprofiles.yaml", "globalsecurityprofiles.yaml"} {
			path := filepath.Join(chart, "crds", name)
			t.Run(path, func(t *testing.T) {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var crd apiextensionsv1.CustomResourceDefinition
				if err := yaml.Unmarshal(data, &crd); err != nil {
					t.Fatal(err)
				}
				for _, version := range crd.Spec.Versions {
					// Unknown CRD fields are pruned by Kubernetes. Both install paths
					// must preserve the upstream action, including its required URL.
					httpRule := version.Schema.OpenAPIV3Schema.Properties["spec"].Properties["rules"].Items.Schema
					proxy := httpRule.Properties["actions"].Properties["proxy"]
					if proxy.Type != "object" || len(proxy.Properties) != 1 ||
						proxy.Properties["url"].Type != "string" ||
						len(proxy.Required) != 1 ||
						proxy.Required[0] != "url" ||
						proxy.Properties["url"].Pattern == "" {
						t.Fatalf("%s schema must preserve and validate actions.proxy.url", version.Name)
					}
					tcp := version.Schema.OpenAPIV3Schema.Properties["spec"].Properties["tcpRules"]
					if tcp.Type != "array" {
						t.Fatalf("%s schema does not preserve tcpRules", version.Name)
					}
					rule := tcp.Items.Schema
					if rule.Properties["action"].Type != "string" || rule.Properties["match"].Type != "array" {
						t.Fatalf("%s schema does not preserve TCP rule action and match", version.Name)
					}
					actions := rule.Properties["action"].Enum
					if len(actions) != 2 || string(actions[0].Raw) != `"Allow"` || string(actions[1].Raw) != `"Deny"` {
						t.Fatalf("%s TCP actions must be Allow and Deny: %v", version.Name, actions)
					}
					cidr := rule.Properties["match"].Items.Schema.Properties["cidrs"].Items.Schema
					if cidr.Type != "string" || cidr.Format != "" || len(cidr.XValidations) != 0 {
						t.Fatalf("%s TCP destinations must accept IP addresses and CIDRs: %+v", version.Name, cidr)
					}
				}
			})
		}
	}
}
