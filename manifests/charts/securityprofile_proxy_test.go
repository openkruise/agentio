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
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/google/cel-go/cel"
	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/openkruise/agentio/pkg/policy"
)

// The source API intentionally delegates TLS action conflicts to consumers.
// Check both boundaries, without adding stricter local admission patches.
// CEL evaluation here is not a live API Server installation/admission test.
func TestSourceProxyAdmissionAndConsumerValidation(t *testing.T) {
	directory := filepath.Join("agentio", "crds")
	environment, err := cel.NewEnv(cel.Variable("self", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"securityprofiles", "globalsecurityprofiles"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(directory, name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var crd apiextensions.CustomResourceDefinition
			if err = yaml.Unmarshal(data, &crd); err != nil {
				t.Fatal(err)
			}
			actions := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"].Properties["rules"].Items.Schema.Properties["actions"]
			urlSchema := actions.Properties["proxy"].Properties["url"]
			if urlSchema.Type != "string" || urlSchema.MinLength == nil || *urlSchema.MinLength != 1 ||
				urlSchema.MaxLength == nil || *urlSchema.MaxLength != 2048 {
				t.Fatal("proxy URL must be a string of 1 to 2048 characters")
			}
			pattern, err := regexp.Compile(urlSchema.Pattern)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				url      string
				prefixOK bool
				valid    bool
			}{
				{"http://proxy.test:443", true, true},
				{"HTTPS://proxy.test:80/", true, true},
				{"socks5://proxy.test:1080", false, false},
				{"xhttp://proxy.test:80", false, false},
				{"http://", true, false},
				{"http://proxy.test", true, false},
				{"http://user:password@proxy.test:80", true, false},
				{"http://proxy.test:80/business", true, false},
			} {
				if pattern.MatchString(tc.url) != tc.prefixOK {
					t.Errorf("unexpected CRD prefix check for %q", tc.url)
				}
				_, err := policy.ValidateTLSAndProxyRule(agents.SecurityRule{
					Match:   []agents.RuleMatch{{Domains: []string{"origin.test"}}},
					Actions: agents.SecurityRuleActions{Proxy: &agents.ProxyAction{URL: tc.url}},
				})
				if (err == nil) != tc.valid {
					t.Errorf("unexpected consumer validation for %q: %v", tc.url, err)
				}
			}
			programs := []cel.Program{}
			for _, rule := range actions.XValidations {
				ast, issues := environment.Compile(rule.Rule)
				if issues.Err() != nil {
					t.Fatal(issues.Err())
				}
				program, err := environment.Program(ast)
				if err != nil {
					t.Fatal(err)
				}
				programs = append(programs, program)
			}
			for _, c := range []struct {
				name             string
				actions          map[string]any
				admitted         bool
				consumerAccepted bool
			}{
				{"only proxy", map[string]any{"proxy": map[string]any{}}, true, true},
				{"passthrough proxy", map[string]any{"proxy": map[string]any{}, "tls": map[string]any{"action": "Passthrough"}}, true, true},
				{"deny proxy", map[string]any{"proxy": map[string]any{}, "tls": map[string]any{"action": "Deny"}}, true, false},
				{"tls headers", map[string]any{"proxy": map[string]any{}, "tls": map[string]any{"action": "Passthrough"}, "headerManipulation": map[string]any{}}, true, false},
				{"tls MCP", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "mcpToolPolicy": map[string]any{}}, true, false},
				{"tls audit", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "audit": []any{map[string]any{"name": "log"}}}, true, false},
				{"tls empty audit", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "audit": []any{}}, true, true},
				{"tls bypass", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "bypass": true}, true, false},
				{"tls disabled bypass", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "bypass": false}, true, true},
				{"tls block", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "block": map[string]any{}}, true, false},
				{"tls callout", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "httpCallout": map[string]any{}}, true, false},
				{"tls token", map[string]any{"tls": map[string]any{"action": "Passthrough"}, "tokenTransformation": map[string]any{}}, true, false},
				{"proxy block", map[string]any{"proxy": map[string]any{}, "block": map[string]any{}}, false, false},
				{"proxy bypass", map[string]any{"proxy": map[string]any{}, "bypass": true}, true, true},
				{"proxy disabled bypass", map[string]any{"proxy": map[string]any{}, "bypass": false}, true, true},
			} {
				t.Run(c.name, func(t *testing.T) {
					if proxy, ok := c.actions["proxy"].(map[string]any); ok {
						proxy["url"] = "http://proxy.test:80"
					}
					valid := true
					for _, program := range programs {
						result, _, err := program.Eval(map[string]any{"self": c.actions})
						if err != nil {
							t.Fatal(err)
						}
						valid = valid && result.Value() == true
					}
					if valid != c.admitted {
						t.Fatalf("admission CEL accepted=%t want %t", valid, c.admitted)
					}
					wire, err := json.Marshal(c.actions)
					if err != nil {
						t.Fatal(err)
					}
					rule := agents.SecurityRule{
						Name:  "source-api",
						Match: []agents.RuleMatch{{Domains: []string{"origin.test"}, Ports: []int32{443}}},
					}
					if err := json.Unmarshal(wire, &rule.Actions); err != nil {
						t.Fatal(err)
					}
					_, err = policy.CompileSNIRules([]agents.SecurityRule{rule})
					if (err == nil) != c.consumerAccepted {
						t.Fatalf("consumer accepted=%t want %t: %v", err == nil, c.consumerAccepted, err)
					}
				})
			}
		})
	}
}
