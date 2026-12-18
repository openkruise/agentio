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

package securityprofile

import (
	"net/netip"
	"testing"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/policy"
	"github.com/openkruise/agentio/pkg/registry/kubernetes/kruise"
)

func TestFromXDSTCPPolicy(t *testing.T) {
	value := &securityv1.SecurityProfile{
		Name:       "policy",
		Namespace:  "ns",
		Uid:        "uid",
		PolicyJson: []byte(`{"rules":[]}`),
		TcpPolicy: &securityv1.TCPPolicy{Rules: []*securityv1.TCPRule{{
			Name:   "private",
			Action: securityv1.TCPAction_TCP_ACTION_DENY,
			Match:  []*securityv1.TCPMatch{{Cidrs: []string{"10.1.2.3/8"}, Ports: []uint32{443}}},
		}}},
	}
	profile, err := FromXDS(value, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if allowed, _ := profile.MatchTCP(netip.MustParseAddrPort("10.2.3.4:443")); allowed {
		t.Fatal("typed TCP deny was lost")
	}
	if value.TcpPolicy.Rules[0].Match[0].Cidrs[0] != "10.1.2.3/8" {
		t.Fatal("wire policy was mutated")
	}
	value.TcpPolicy.Rules[0].Match[0].Cidrs[0] = "invalid"
	if _, err := FromXDS(value, "", nil); err == nil {
		t.Fatal("invalid wire TCP policy accepted")
	}
}

func TestTCPMatcherAcrossProfileSources(t *testing.T) {
	sandbox := &agents.Sandbox{}
	sandbox.Name = "client"
	sandbox.Namespace = "demo"
	sandbox.Annotations = map[string]string{
		kruise.AnnotationSecurityProfile: `{"tcpRules":[
			{"name":"except","action":"Allow","match":[
				{"cidrs":["10.0.0.1","10.0.0.2"],"ports":[443]},
				{"cidrs":["2001:db8::1"],"ports":[80]}]},
			{"name":"private","action":"Deny","match":[{"cidrs":["10.0.0.0/8","2001:db8::/32"]}]}
		]}`,
	}
	inline, err := NewSandboxProfile(sandbox)
	if err != nil {
		t.Fatal(err)
	}
	local, err := NewProfile(sandbox, inline.Spec)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := policy.CompileTCPRules(inline.Spec.TCPRules)
	if err != nil {
		t.Fatal(err)
	}
	xds, err := FromXDS(&securityv1.SecurityProfile{
		Name:       sandbox.Name,
		PolicyJson: []byte("{}"),
		TcpPolicy:  tcp,
	}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for source, profile := range map[string]*Profile{"inline": inline, "local": local, "xds": xds} {
		for _, tc := range []struct {
			target string
			allow  bool
			index  int
		}{
			{"10.0.0.2:443", true, 0},
			{"10.0.0.2:80", false, 1},
			{"[2001:db8::1]:80", true, 0},
			{"[2001:db8::1]:443", false, 1},
			{"192.0.2.1:443", true, -1},
		} {
			allow, index := profile.MatchTCP(netip.MustParseAddrPort(tc.target))
			if allow != tc.allow || index != tc.index {
				t.Errorf("%s %s: got (%v, %d), want (%v, %d)", source, tc.target, allow, index, tc.allow, tc.index)
			}
		}
	}
}
