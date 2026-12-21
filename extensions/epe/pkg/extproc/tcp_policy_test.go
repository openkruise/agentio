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

package extproc

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	"google.golang.org/protobuf/types/known/structpb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc/attributes"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/block"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/bypass"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/headermutation"
	proxyfilter "github.com/openkruise/agentio/extensions/epe/pkg/filters/proxy"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/profilestore"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/pkg/dns"
)

func TestProxySkipsRemainingHTTPAndTCPRules(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition(), block.Definition())
	if err != nil {
		t.Fatal(err)
	}
	tcp := func(action agents.TCPActionType, cidr string) []agents.TCPRule {
		return []agents.TCPRule{{Name: "target", Action: action, Match: []agents.TCPMatch{{CIDRs: []string{cidr}}}}}
	}
	denyAll := tcp(agents.TCPActionDeny, "0.0.0.0/0")
	for _, tc := range []struct {
		name       string
		prior      []agents.TCPRule
		current    []agents.TCPRule
		laterBlock bool
		status     int
	}{
		{name: "current and later TCP deny", current: denyAll},
		{name: "earlier unmatched TCP deny is not reapplied to proxy", prior: tcp(agents.TCPActionDeny, "192.0.2.0/24")},
		{name: "earlier terminal TCP deny stands", prior: denyAll, status: 403},
		{
			name:       "proxy skips current TCP and later HTTP block",
			current:    tcp(agents.TCPActionAllow, "0.0.0.0/0"),
			laterBlock: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := profilestore.MakeFakeStore(regs...)
			add := func(name string, priority int32, rules []agents.SecurityRule, targets []agents.TCPRule) {
				store.ProfileSet(&agents.SecurityProfile{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns"},
					Spec:       agents.SecurityProfileSpec{Priority: &priority, Rules: rules, TCPRules: targets},
				})
			}
			if tc.prior != nil {
				add("prior", 100, nil, tc.prior)
			}
			match := []agents.RuleMatch{{Domains: []string{"origin.invalid"}}}
			add("proxy", 200, []agents.SecurityRule{{
				Name:    "proxy",
				Match:   match,
				Actions: agents.SecurityRuleActions{Proxy: &agents.ProxyAction{URL: "https://proxy.example:8443"}},
			}}, tc.current)
			var later []agents.SecurityRule
			if tc.laterBlock {
				later = []agents.SecurityRule{{
					Name:    "block",
					Match:   match,
					Actions: agents.SecurityRuleActions{Block: &agents.BlockAction{StatusCode: 451}},
				}}
			}
			add("later", 300, later, denyAll)
			lookup := dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
				t.Errorf("unexpected EPE lookup for %q", host)
				return dns.LookupResult{}, dns.ErrNoAddresses
			})
			targets := egressauthz.NewAggregate(dns.NewClient(lookup, 0))
			server := NewServer(ServerDeps{
				Registrations:    regs,
				Resolve:          securityprofile.NewResolver(store, regs, nil, targets),
				AuthorizeRequest: targets.Authorize,
			})
			headers := makeRequestHeaders("origin.invalid", "/", "GET")
			headers.Headers.Headers = append(
				headers.Headers.Headers,
				&corev3.HeaderValue{Key: ":scheme", RawValue: []byte("https")},
			)
			attrs := makeAttrsWithLabels("ns", "pod", "")
			fields := attrs[attributes.ExtProcAttrsKey].Fields
			fields[attributes.FilterStateWorkloadUID] = structpb.NewStringValue("workload")
			// A ServiceEntry fixes the direct target before proxy selection.
			fields[attributes.FilterStateRouteUpstream] = structpb.NewStringValue("10.0.0.1:443")
			responses, err := server.HandleRequestHeaders(t.Context(), headers, attrs, newStreamState())
			if err != nil {
				t.Fatal(err)
			}
			response := responses[0]
			status := int(response.GetImmediateResponse().GetStatus().GetCode())
			if status != tc.status || responseUpstream(response) != nil {
				t.Fatalf("unexpected response: %v", response)
			}
			if tc.status != 0 {
				if response.GetDynamicMetadata() != nil {
					t.Fatal("denial published routing metadata")
				}
				return
			}
			effect := classifyResponse(response, false)
			if !slices.Contains(effect.mutationReasons, reasonUpstreamTargetOverridden) {
				t.Fatalf("proxy-only audit effect = %v, want mutated", effect)
			}
			proxy := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()
			if proxy["address"].GetStringValue() != "proxy.example:8443" ||
				proxy["origin_authority"].GetStringValue() != "origin.invalid:443" ||
				proxy["sni"].GetStringValue() != "proxy.example" ||
				proxy["server_name"].GetStringValue() != "proxy.example" {
				t.Fatalf("unexpected proxy metadata: %v", proxy)
			}
		})
	}
}

func TestSecurityProfileTCPFallthroughAfterHTTPRules(t *testing.T) {
	regs, err := filter.Build(bypass.Definition(), block.Definition(), headermutation.Definition())
	if err != nil {
		t.Fatal(err)
	}
	setHeaderAction := agents.SecurityRuleActions{HeaderManipulation: &agents.HeaderManipulationAction{
		Set: []agents.HeaderValue{{Name: "x-token", Value: "injected"}},
	}}
	for _, tc := range []struct {
		name      string
		action    agents.SecurityRuleActions
		tcpAction agents.TCPActionType
		unmatched bool
		status    int
		outcome   string
		reason    string
	}{
		{name: "empty HTTP rules", tcpAction: agents.TCPActionDeny, status: 403, outcome: "blocked", reason: "egress_denied"},
		{name: "mutation falls through", action: setHeaderAction, tcpAction: agents.TCPActionDeny, status: 403, outcome: "blocked", reason: "egress_denied"},
		{name: "bypass skips TCP deny", action: agents.SecurityRuleActions{Bypass: true}, tcpAction: agents.TCPActionDeny, outcome: "bypassed", reason: "explicit_bypass"},
		{name: "block wins over TCP allow", action: agents.SecurityRuleActions{Block: &agents.BlockAction{StatusCode: 451}}, tcpAction: agents.TCPActionAllow, status: 451, outcome: "blocked", reason: "policy_blocked"},
		{name: "TCP allow pins address", tcpAction: agents.TCPActionAllow, outcome: "bypassed", reason: "destination_allowed"},
		{name: "unmatched TCP rule", tcpAction: agents.TCPActionAllow, unmatched: true, outcome: "passthrough", reason: "no_rule_matched"},
		{name: "header change before TCP allow", action: setHeaderAction, tcpAction: agents.TCPActionAllow, outcome: "mutated", reason: "request_headers_modified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := profilestore.MakeFakeStore(regs...)
			spec := agents.SecurityProfileSpec{
				TCPRules: []agents.TCPRule{
					{
						Name:   "target",
						Action: tc.tcpAction,
						Match:  []agents.TCPMatch{{CIDRs: []string{"10.0.0.0/8"}, Ports: []int32{443}}},
					},
				},
			}
			if tc.unmatched {
				spec.TCPRules[0].Match[0].Ports = []int32{8443}
			}
			if tc.action.Bypass || tc.action.Block != nil || tc.action.HeaderManipulation != nil {
				spec.Rules = []agents.SecurityRule{
					{Name: "http", Match: []agents.RuleMatch{{Domains: []string{"*"}}}, Actions: tc.action},
				}
			}
			store.ProfileSet(
				&agents.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: "profile", Namespace: "ns"}, Spec: spec},
			)
			targets := egressauthz.NewAggregate(dns.NewClient(nil, 0))
			audit := &capturedAuditLogger{}
			srv := NewServer(ServerDeps{
				AuditLogger:      audit,
				Registrations:    regs,
				Resolve:          securityprofile.NewResolver(store, regs, nil, targets),
				AuthorizeRequest: targets.Authorize,
			})
			stream := &collectingStream{
				ctx: t.Context(),
				msgs: []*extProcPb.ProcessingRequest{{
					Request: &extProcPb.ProcessingRequest_RequestHeaders{
						RequestHeaders: makeRequestHeaders("10.1.2.3:443", "/", "GET"),
					},
					Attributes: makeAttrsWithLabels("ns", "pod", ""),
				}},
			}
			if err := srv.Process(stream); err != nil {
				t.Fatal(err)
			}
			if len(audit.entries) != 1 || audit.entries[0].Outcome != tc.outcome ||
				!slices.Equal(audit.entries[0].Reasons, []string{tc.reason}) {
				t.Fatalf("audit = %+v, want %s [%s]", audit.entries, tc.outcome, tc.reason)
			}
			responses := stream.sent
			if tc.status != 0 {
				if got := int(responses[0].GetImmediateResponse().GetStatus().GetCode()); got != tc.status {
					t.Fatalf("status=%d, want %d: %v", got, tc.status, responses)
				}
			} else if got := responseUpstream(responses[0]).GetFields()[upstreamAddressField].GetStringValue(); got != "10.1.2.3:443" {
				t.Fatalf("target not pinned: %s", got)
			}
		})
	}
}

func TestSecurityProfileWholeProfilePriority(t *testing.T) {
	regs, err := filter.Build(bypass.Definition(), block.Definition(), headermutation.Definition())
	if err != nil {
		t.Fatal(err)
	}
	tcp := func(action agents.TCPActionType, cidr string) []agents.TCPRule {
		return []agents.TCPRule{{Name: "target", Action: action, Match: []agents.TCPMatch{{CIDRs: []string{cidr}}}}}
	}
	bypassRule := agents.SecurityRule{
		Name:    "bypass",
		Match:   []agents.RuleMatch{{Domains: []string{"*"}}},
		Actions: agents.SecurityRuleActions{Bypass: true},
	}
	blockRule := agents.SecurityRule{
		Name:    "block",
		Match:   []agents.RuleMatch{{Domains: []string{"*"}}},
		Actions: agents.SecurityRuleActions{Block: &agents.BlockAction{StatusCode: 451}},
	}
	for _, tc := range []struct {
		name   string
		first  agents.SecurityProfileSpec
		second agents.SecurityProfileSpec
		host   string
		status int
	}{
		{name: "higher TCP deny beats lower HTTP bypass", first: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionDeny, "10.0.0.0/8")}, second: agents.SecurityProfileSpec{Rules: []agents.SecurityRule{bypassRule}}, host: "10.1.2.3:443", status: 403},
		{name: "higher TCP allow beats lower HTTP block", first: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionAllow, "10.0.0.0/8")}, second: agents.SecurityProfileSpec{Rules: []agents.SecurityRule{blockRule}}, host: "10.1.2.3:443"},
		{name: "higher HTTP bypass beats lower TCP deny", first: agents.SecurityProfileSpec{Rules: []agents.SecurityRule{bypassRule}}, second: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionDeny, "0.0.0.0/0")}, host: "10.1.2.3:443"},
		{name: "unmatched higher TCP continues to HTTP", first: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionDeny, "10.0.0.0/8")}, second: agents.SecurityProfileSpec{Rules: []agents.SecurityRule{bypassRule}}, host: "203.0.113.8:443"},
		{name: "unmatched higher TCP continues to lower TCP", first: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionDeny, "10.0.0.0/8")}, second: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionDeny, "0.0.0.0/0")}, host: "203.0.113.8:443", status: 403},
		{name: "only complete chain defaults allow", first: agents.SecurityProfileSpec{TCPRules: tcp(agents.TCPActionDeny, "10.0.0.0/8")}, host: "203.0.113.8:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := profilestore.MakeFakeStore(regs...)
			firstPriority, secondPriority := int32(100), int32(200)
			tc.first.Priority = &firstPriority
			tc.second.Priority = &secondPriority
			store.ProfileSet(
				&agents.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: "first", Namespace: "ns"}, Spec: tc.first},
			)
			store.ProfileSet(
				&agents.SecurityProfile{
					ObjectMeta: metav1.ObjectMeta{Name: "second", Namespace: "ns"},
					Spec:       tc.second,
				},
			)
			targets := egressauthz.NewAggregate(dns.NewClient(nil, 0))
			srv := NewServer(
				ServerDeps{
					Registrations:    regs,
					Resolve:          securityprofile.NewResolver(store, regs, nil, targets),
					AuthorizeRequest: targets.Authorize,
				},
			)
			responses, err := srv.HandleRequestHeaders(
				t.Context(),
				makeRequestHeaders(tc.host, "/", "GET"),
				makeAttrsWithLabels("ns", "pod", ""),
				newStreamState(),
			)
			if err != nil {
				t.Fatal(err)
			}
			got := int(responses[0].GetImmediateResponse().GetStatus().GetCode())
			if got != tc.status {
				t.Fatalf("status=%d, want %d: %v", got, tc.status, responses)
			}
			if got == 0 && responseUpstream(responses[0]) == nil {
				t.Fatal("allowed destination was not pinned")
			}
		})
	}
}

func TestHTTPBypassKeepsEarlierTCPFilteringWithinEachRequest(t *testing.T) {
	regs, err := filter.Build(bypass.Definition())
	if err != nil {
		t.Fatal(err)
	}
	store := profilestore.MakeFakeStore(regs...)
	store.ProfileSet(&agents.SecurityProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "first", Namespace: "ns"},
		Spec: agents.SecurityProfileSpec{
			Priority: new(int32(100)),
			TCPRules: []agents.TCPRule{{
				Name:   "deny-private",
				Action: agents.TCPActionDeny,
				Match:  []agents.TCPMatch{{CIDRs: []string{"10.0.0.0/8"}}},
			}},
		},
	})
	store.ProfileSet(&agents.SecurityProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "second", Namespace: "ns"},
		Spec: agents.SecurityProfileSpec{
			Priority: new(int32(200)),
			Rules: []agents.SecurityRule{{
				Name:    "bypass",
				Match:   []agents.RuleMatch{{Domains: []string{"*"}}},
				Actions: agents.SecurityRuleActions{Bypass: true},
			}},
		},
	})
	lookups := 0
	lookup := dns.LookupFunc(func(context.Context, string, dns.Family) (dns.LookupResult, error) {
		lookups++
		return dns.LookupResult{Addresses: []netip.Addr{
			netip.MustParseAddr("10.1.2.3"),
			netip.AddrFrom4([4]byte{203, 0, 113, byte(lookups)}),
		}}, nil
	})
	targets := egressauthz.NewAggregate(dns.NewClient(lookup, 0, dns.WithCache(0)))
	server := NewServer(ServerDeps{
		Registrations:    regs,
		Resolve:          securityprofile.NewResolver(store, regs, nil, targets),
		AuthorizeRequest: targets.Authorize,
	})
	for i, want := range []string{"203.0.113.1:443", "203.0.113.2:443"} {
		responses, err := server.HandleRequestHeaders(
			t.Context(), makeRequestHeaders("pool.example:443", "/", "GET"),
			makeAttrsWithLabels("ns", "pod", ""), newStreamState(),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := responseUpstream(responses[0]).GetFields()[upstreamAddressField].GetStringValue()
		if got != want || lookups != i+1 {
			t.Fatalf("request %d: upstream=%s lookups=%d, want %s and one lookup per request", i+1, got, lookups, want)
		}
	}
}

// A checkpoint must fail locally just like final authorization; a transport
// error could let Envoy continue when failureModeAllow is enabled.
func TestTCPCheckpointResolutionFailureReturnsLocalReply(t *testing.T) {
	regs, err := filter.Build(bypass.Definition())
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []error{errors.New("private DNS failure"), context.DeadlineExceeded} {
		for _, path := range []string{"no-tcp", "checkpoint", "bypass-before-checkpoint"} {
			t.Run(fmt.Sprintf("%v/%s", failure, path), func(t *testing.T) {
				store := profilestore.MakeFakeStore(regs...)
				spec := agents.SecurityProfileSpec{}
				if path != "no-tcp" {
					spec.TCPRules = []agents.TCPRule{
						{
							Name:   "deny-all",
							Action: agents.TCPActionDeny,
							Match:  []agents.TCPMatch{{CIDRs: []string{"0.0.0.0/0"}}},
						},
					}
				}
				if path == "bypass-before-checkpoint" {
					spec.Rules = []agents.SecurityRule{{
						Name:    "bypass",
						Match:   []agents.RuleMatch{{Domains: []string{"*"}}},
						Actions: agents.SecurityRuleActions{Bypass: true},
					}}
				}
				store.ProfileSet(
					&agents.SecurityProfile{
						ObjectMeta: metav1.ObjectMeta{Name: "profile", Namespace: "ns"},
						Spec:       spec,
					},
				)
				client := dns.NewClient(
					dns.LookupFunc(func(context.Context, string, dns.Family) (dns.LookupResult, error) {
						return dns.LookupResult{}, failure
					}),
					0,
				)
				targets := egressauthz.NewAggregate(client)
				audit := &capturedAuditLogger{}
				server := NewServer(
					ServerDeps{
						AuditLogger:      audit,
						Registrations:    regs,
						Resolve:          securityprofile.NewResolver(store, regs, nil, targets),
						AuthorizeRequest: targets.Authorize,
					},
				)
				stream := &collectingStream{ctx: t.Context(),
					msgs: []*extProcPb.ProcessingRequest{
						{
							Request: &extProcPb.ProcessingRequest_RequestHeaders{
								RequestHeaders: makeRequestHeaders("blocked.example:443", "/", "GET"),
							},
							Attributes: makeAttrsWithLabels("ns", "pod", ""),
						},
					}}
				if err := server.Process(stream); err != nil {
					t.Fatalf("authorization escaped as transport failure: %v", err)
				}
				if len(stream.sent) != 1 {
					t.Fatalf("responses=%v", stream.sent)
				}
				reply := stream.sent[0].GetImmediateResponse()
				if reply.GetStatus().GetCode() != 500 || reply.GetDetails() != "epe_request_authorization_failed" ||
					strings.Contains(string(reply.GetBody()), failure.Error()) {
					t.Fatalf("reply=%v", reply)
				}
				if stream.sent[0].GetDynamicMetadata() != nil {
					t.Fatal("failed authorization published an upstream")
				}
				if len(audit.entries) != 1 {
					t.Fatalf("audit=%v", audit.entries)
				}
				entry := audit.entries[0]
				if entry.Outcome != "blocked" ||
					!slices.Equal(entry.Reasons, []string{"request_authorization_failed"}) ||
					entry.ResponseCodeDetails != reply.GetDetails() {
					t.Fatalf("authorization failure audit = %+v", entry)
				}
				if entry.Authorization == nil || entry.Authorization.Action != "error" ||
					entry.Authorization.Reason != filter.AuthorizationReasonResolutionFailed ||
					!strings.Contains(entry.Error, failure.Error()) {
					t.Fatalf("audit=%+v", entry)
				}
			})
		}
	}
}
