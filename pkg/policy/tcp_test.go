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
	"net/netip"
	"slices"
	"testing"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
)

func TestTCPRulesOrderedDestinationMatching(t *testing.T) {
	rules := []agents.TCPRule{
		{
			Name:   "exception",
			Action: agents.TCPActionAllow,
			Match:  []agents.TCPMatch{{CIDRs: []string{"10.1.0.1/16"}, Ports: []int32{443}}},
		},
		{
			Name:   "private",
			Action: agents.TCPActionDeny,
			Match:  []agents.TCPMatch{{CIDRs: []string{"10.0.0.0/8", "fc00::/7"}}},
		},
	}
	compiled, err := CompileTCPRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		allow  bool
		index  int
	}{
		{"10.1.0.2:443", true, 0}, {"10.1.0.2:80", false, 1}, {"[fd00::1]:443", false, 1}, {"192.0.2.1:443", true, -1}, {"[::ffff:10.1.0.2]:443", true, 0},
	} {
		allow, index := MatchTCPRules(compiled.Rules, netip.MustParseAddrPort(tc.target))
		if allow != tc.allow || index != tc.index {
			t.Errorf("%s: %v/%d", tc.target, allow, index)
		}
	}
	for _, rule := range []agents.TCPRule{
		{Name: "bad", Action: agents.TCPActionDeny},
		{Name: "bad", Action: "allow", Match: []agents.TCPMatch{{}}},
		{Name: "bad", Action: "deny", Match: []agents.TCPMatch{{}}},
		{Name: "bad", Action: agents.TCPActionDeny, Match: []agents.TCPMatch{{CIDRs: []string{"140.205.162.999"}}}},
		{Name: "bad", Action: agents.TCPActionDeny, Match: []agents.TCPMatch{{CIDRs: []string{"140.205.162.5/33"}}}},
		{Name: "bad", Action: agents.TCPActionDeny, Match: []agents.TCPMatch{{CIDRs: []string{"fe80::1%eth0"}}}},
		{Name: "bad", Action: "invalid", Match: []agents.TCPMatch{{}}},
		{Name: "bad", Action: agents.TCPActionDeny, Match: []agents.TCPMatch{{CIDRs: []string{"::ffff:10.0.0.0/120"}}}},
		{Name: "bad", Action: agents.TCPActionDeny, Match: []agents.TCPMatch{{Ports: []int32{65536}}}},
	} {
		if _, err := CompileTCPRules([]agents.TCPRule{rule}); err == nil {
			t.Fatalf("invalid rule accepted: %+v", rule)
		}
	}
	empty, err := CompileTCPRules(nil)
	if err != nil || empty == nil {
		t.Fatalf("empty policy: %v %v", empty, err)
	}
	if allow, _ := MatchTCPRules(empty.Rules, netip.MustParseAddrPort("192.0.2.1:443")); !allow {
		t.Fatal("empty policy must allow")
	}
}

func TestGlobalTCPPeers(t *testing.T) {
	services := krt.NewStaticCollection(nil, []*corev1.Service{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "root", Name: "db"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.1.0.1"},
	}}, krt.WithStop(t.Context().Done()))
	inputs := testTrafficPolicyInputs("root", services, nil, nil, nil)
	source := model.SecurityProfile{Global: true, Name: "global"}
	source.Spec.TCPRules = []agents.TCPRule{{
		Name:   "deny",
		Action: agents.TCPActionDeny,
		Match: []agents.TCPMatch{
			{Peers: []agents.TrafficPolicyPeer{{FQDN: "missing.example.com"}}},
			{
				CIDRs: []string{"10.0.0.1"},
				Peers: []agents.TrafficPolicyPeer{
					{Service: &agents.TrafficPolicyServiceRef{Name: "db"}},
					{CIDR: "192.0.2.123/24"},
				},
			},
			{Ports: []int32{80}},
		},
	}}
	compiled, err := CompileSecurityProfile(krt.TestingDummyContext{}, source, inputs)
	if err != nil {
		t.Fatal(err)
	}
	got := compiled.TCPPolicy.Rules[0].Match
	if len(got) != 2 || !slices.Equal(got[0].Cidrs, []string{"10.0.0.1/32", "10.1.0.1/32", "192.0.2.0/24"}) ||
		len(got[1].Cidrs) != 0 || !slices.Equal(got[1].Ports, []uint32{80}) {
		t.Fatalf("unexpected TCP matches: %v", got)
	}
	if _, err := CompileTCPMatcher(source.Spec.TCPRules); err == nil {
		t.Fatal("unresolved peers must not compile into a local wildcard matcher")
	}
}

func TestValidateTCPPeers(t *testing.T) {
	for _, peer := range []agents.TrafficPolicyPeer{
		{CIDR: "10.0.0.0/33"},
		{CIDR: "::ffff:192.0.2.1"},
		{FQDN: "*.example.com"},
		{Workload: &agents.TrafficPolicyWorkloadRef{Namespace: "demo", Selector: map[string]string{"bad label": "db"}}},
	} {
		rules := []agents.TCPRule{{
			Name:   "invalid",
			Action: agents.TCPActionAllow,
			Match:  []agents.TCPMatch{{Peers: []agents.TrafficPolicyPeer{peer}}},
		}}
		if err := ValidateTCPRules(rules); err == nil {
			t.Errorf("accepted invalid peer %+v", peer)
		}
	}
}

func TestTCPRulesSingleAddress(t *testing.T) {
	for _, tc := range []struct {
		address string
		prefix  string
		target  string
		other   string
	}{
		{"140.205.162.5", "140.205.162.5/32", "140.205.162.5:443", "140.205.162.6:443"},
		{"2001:db8::1", "2001:db8::1/128", "[2001:db8::1]:443", "[2001:db8::2]:443"},
	} {
		t.Run(tc.address, func(t *testing.T) {
			compiled, err := CompileTCPRules([]agents.TCPRule{{
				Name:   "deny-host",
				Action: agents.TCPActionDeny,
				Match:  []agents.TCPMatch{{CIDRs: []string{tc.address}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if got := compiled.Rules[0].Match[0].Cidrs[0]; got != tc.prefix {
				t.Fatalf("normalized address = %s, want %s", got, tc.prefix)
			}
			if allow, index := MatchTCPRules(compiled.Rules, netip.MustParseAddrPort(tc.target)); allow || index != 0 {
				t.Fatalf("configured address was not denied: allow=%v, index=%d", allow, index)
			}
			if allow, index := MatchTCPRules(compiled.Rules, netip.MustParseAddrPort(tc.other)); !allow || index != -1 {
				t.Fatalf("adjacent address was denied: allow=%v, index=%d", allow, index)
			}
		})
	}
}
