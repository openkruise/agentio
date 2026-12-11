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

package policy

import (
	"testing"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"

	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
	"github.com/openkruise/agentio/pkg/features"
)

func TestSNIProxyProjectionAndMergeIdentity(t *testing.T) {
	oldSNI := features.EnableSNITrafficPolicy
	features.EnableSNITrafficPolicy = true
	defer func() { features.EnableSNITrafficPolicy = oldSNI }()
	makeRule := func(domain, endpoint string) agents.SecurityRule {
		r := agents.SecurityRule{Match: []agents.RuleMatch{{Domains: []string{domain}, Ports: []int32{8443}}},
			Actions: agents.SecurityRuleActions{TLS: &agents.TLSAction{Action: agents.TLSActionPassthrough}}}
		if endpoint != "" {
			r.Actions.Proxy = &agents.ProxyAction{URL: endpoint}
		}
		return r
	}
	rules := []agents.SecurityRule{
		makeRule("a.test", "http://PROXY.test.:443/"),
		makeRule("b.test", "http://proxy.test:443"),
		makeRule("c.test", "https://proxy.test:443"),
		makeRule("d.test", "https://other.test:443"),
		makeRule("e.test", "https://other.test:80"),
		makeRule("f.test", ""),
	}
	compiled, err := CompileSNIRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Rules) != 5 || len(compiled.Rules[0].Match.Sni) != 2 {
		t.Fatalf("incorrect merging: %v", compiled)
	}
	legacy := LegacySNIPolicy(compiled)
	for i, want := range []struct {
		host string
		port uint32
		tls  bool
	}{
		{"proxy.test", 443, false}, {"proxy.test", 443, true}, {"other.test", 443, true}, {"other.test", 80, true},
	} {
		got := compiled.Rules[i].GetProxyAddress()
		if got == nil || got.Host != want.host || got.Port != want.port || got.RequireTls != want.tls {
			t.Fatalf("rule %d proxy = %v", i, got)
		}
		if legacy.Rules[i].GetAction() != extensionsv1.SniAction_SNI_ACTION_DENY {
			t.Fatalf("legacy rule %d must reject a proxy it cannot execute", i)
		}
	}
	if compiled.Rules[4].GetProxyAddress() != nil ||
		legacy.Rules[4].GetAction() != extensionsv1.SniAction_SNI_ACTION_PASSTHROUGH {
		t.Fatal("ordinary passthrough changed")
	}
	for _, modify := range []func(*agents.SecurityRule){
		func(r *agents.SecurityRule) { r.Actions.TLS.Action = agents.TLSActionDeny },
		func(r *agents.SecurityRule) { r.Actions.HeaderManipulation = &agents.HeaderManipulationAction{} },
	} {
		r := makeRule("a.test", "http://proxy.test:80")
		modify(&r)
		if _, err := CompileSNIRules([]agents.SecurityRule{r}); err == nil {
			t.Fatal("invalid TLS proxy accepted")
		}
	}
}

func TestSNIProxyProjectionWithSNIPolicyDisabled(t *testing.T) {
	old := features.EnableSNITrafficPolicy
	features.EnableSNITrafficPolicy = false
	t.Cleanup(func() { features.EnableSNITrafficPolicy = old })
	rule := agents.SecurityRule{
		Match: []agents.RuleMatch{{Domains: []string{"origin.test"}}},
		Actions: agents.SecurityRuleActions{
			TLS:   &agents.TLSAction{Action: agents.TLSActionPassthrough},
			Proxy: &agents.ProxyAction{URL: "http://proxy.test:80"},
		},
	}
	compiled, err := CompileSNIRules([]agents.SecurityRule{rule})
	if err != nil {
		t.Fatal(err)
	}
	if rules := compiled.GetRules(); len(rules) != 1 || rules[0].GetProxyAddress().GetHost() != "proxy.test" {
		t.Fatalf("missing proxy address in compiled SNI policy: %v", compiled)
	}
}

func TestHTTPProxyProjectionWithSNIPolicyDisabled(t *testing.T) {
	old := features.EnableSNITrafficPolicy
	features.EnableSNITrafficPolicy = false
	t.Cleanup(func() { features.EnableSNITrafficPolicy = old })

	httpOnly := agents.SecurityRule{
		Match:   []agents.RuleMatch{{Domains: []string{"origin.test"}, Schemes: []string{"http"}}},
		Actions: agents.SecurityRuleActions{Proxy: &agents.ProxyAction{URL: "http://proxy.test:80"}},
	}
	httpsNamed := agents.SecurityRule{
		Match:   []agents.RuleMatch{{Domains: []string{"origin.test"}, Ports: []int32{8443}}},
		Actions: agents.SecurityRuleActions{Proxy: &agents.ProxyAction{URL: "http://proxy.test:80"}},
	}
	httpsWildcardMatch := agents.SecurityRule{
		Match:   []agents.RuleMatch{{Domains: []string{"*"}, Schemes: []string{"https"}, Ports: []int32{8443}}},
		Actions: agents.SecurityRuleActions{Proxy: &agents.ProxyAction{URL: "http://proxy.test:80"}},
	}
	missingDomains := httpsWildcardMatch
	missingDomains.Match = []agents.RuleMatch{{Schemes: []string{"https"}}}
	for _, rule := range []agents.SecurityRule{{Actions: httpsWildcardMatch.Actions}, missingDomains} {
		if _, err := CompileSNIRules([]agents.SecurityRule{rule}); err == nil {
			t.Fatal("invalid proxy rule gained an implicit wildcard match")
		}
	}

	if compiled, err := CompileSNIRules([]agents.SecurityRule{httpOnly}); err != nil || compiled != nil {
		t.Fatalf("HTTP-only proxy compiled to an SNI rule: compiled=%v err=%v", compiled, err)
	}

	for _, tc := range []struct {
		name      string
		rule      agents.SecurityRule
		wantSNI   string
		wantPorts []uint32
	}{
		{name: "named", rule: httpsNamed, wantSNI: "origin.test", wantPorts: []uint32{8443}},
		{name: "wildcard match", rule: httpsWildcardMatch, wantSNI: "*", wantPorts: []uint32{8443}},
	} {
		compiled, err := CompileSNIRules([]agents.SecurityRule{tc.rule})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if compiled == nil || len(compiled.Rules) != 1 ||
			len(compiled.Rules[0].GetMatch().GetSni()) != 1 ||
			compiled.Rules[0].GetMatch().GetSni()[0] != tc.wantSNI ||
			len(compiled.Rules[0].GetMatch().GetPorts()) != len(tc.wantPorts) {
			t.Fatalf("%s: unexpected SNI projection: %v", tc.name, compiled)
		}
	}
}
