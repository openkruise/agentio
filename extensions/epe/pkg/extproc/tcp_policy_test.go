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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	securityv1 "github.com/openkruise/agentio/api/security/v1"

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
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

type fixedProxyProfiles []*securityprofile.Profile

func (p fixedProxyProfiles) ResolveProfiles(context.Context, subject.Subject) ([]*securityprofile.Profile, error) {
	return p, nil
}

func TestSecurityProfileTCPRulesCheckProxyRequestOrigin(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition(), block.Definition())
	if err != nil {
		t.Fatal(err)
	}
	lower, err := securityprofile.FromXDS(&securityv1.SecurityProfile{
		Name:       "lower-block",
		Namespace:  "ns",
		Uid:        "lower-block",
		PolicyJson: []byte(`{"rules":[{"name":"block","match":[{"domains":["*"]}],"actions":{"block":{"statusCode":451}}}]}`),
	}, "", regs)
	if err != nil {
		t.Fatal(err)
	}
	for _, originAllowed := range []bool{true, false} {
		t.Run(fmt.Sprint(originAllowed), func(t *testing.T) {
			proxyAction, originAction := agents.TCPActionAllow, agents.TCPActionDeny
			if originAllowed {
				proxyAction, originAction = originAction, proxyAction
			}
			spec := agents.SecurityProfileSpec{
				Rules: []agents.SecurityRule{{
					Name:    "proxy",
					Match:   []agents.RuleMatch{{Domains: []string{"203.0.113.10"}}},
					Actions: agents.SecurityRuleActions{Proxy: &agents.ProxyAction{URL: "http://192.0.2.20:8080"}},
				}},
				TCPRules: []agents.TCPRule{
					{
						Name:   "origin",
						Action: originAction,
						Match:  []agents.TCPMatch{{CIDRs: []string{"203.0.113.10/32"}, Ports: []int32{80}}},
					},
					{
						Name:   "proxy",
						Action: proxyAction,
						Match:  []agents.TCPMatch{{CIDRs: []string{"192.0.2.20/32"}, Ports: []int32{8080}}},
					},
				},
			}
			policyJSON, err := json.Marshal(model.HTTPPolicyFor(&spec))
			if err != nil {
				t.Fatal(err)
			}
			profile := securityv1.SecurityProfile{
				Name:       "profile",
				Namespace:  "ns",
				Uid:        "proxy-profile",
				PolicyJson: policyJSON,
			}
			profile.TcpPolicy, err = policy.CompileTCPRules(spec.TCPRules)
			if err != nil {
				t.Fatal(err)
			}
			compiled, err := securityprofile.FromXDS(&profile, "", regs)
			if err != nil {
				t.Fatal(err)
			}
			targets := egressauthz.NewAggregate(dns.NewClient(nil, 0))
			server := NewServer(ServerDeps{
				Registrations:    regs,
				Resolve:          securityprofile.NewResolver(fixedProxyProfiles{compiled, lower}, regs, nil, targets),
				AuthorizeRequest: targets.Authorize,
			})
			headers := makeRequestHeaders("203.0.113.10", "/", "GET")
			headers.Headers.Headers = append(
				headers.Headers.Headers,
				&corev3.HeaderValue{Key: ":scheme", RawValue: []byte("http")},
			)
			attrs := makeAttrsWithLabels("ns", "pod", "")
			fields := attrs[attributes.ExtProcAttrsKey].Fields
			fields[attributes.FilterStateWorkloadUID] = structpb.NewStringValue("workload")
			fields[attributes.AttrDestinationAddress] = structpb.NewStringValue("203.0.113.10:80")
			state := newStreamState()
			responses, err := server.HandleRequestHeaders(t.Context(), headers, attrs, state)
			if err != nil {
				t.Fatal(err)
			}
			response := responses[0]
			if !originAllowed {
				if got := response.GetImmediateResponse().GetDetails(); got != "epe_egress_denied" {
					t.Fatalf("expected origin denial: %v (evaluation error: %s)", response, state.stream.Info.Error)
				}
				return
			}
			decision := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()["decision"].GetStringValue()
			var got upstreamproxy.Decision
			if err := json.Unmarshal([]byte(decision), &got); err != nil ||
				got.ProxyAddress.String() != "192.0.2.20:8080" {
				t.Fatalf(
					"unexpected decision: %v, %v (%v, evaluation error: %s)",
					got,
					err,
					response,
					state.stream.Info.Error,
				)
			}
		})
	}
}

func TestSecurityProfileTCPFallthroughAfterHTTPRules(t *testing.T) {
	regs, err := filter.Build(bypass.Definition(), block.Definition(), headermutation.Definition())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		action    agents.SecurityRuleActions
		tcpAction agents.TCPActionType
		status    int
	}{
		{name: "empty HTTP rules", tcpAction: agents.TCPActionDeny, status: 403},
		{name: "mutation falls through", action: agents.SecurityRuleActions{HeaderManipulation: &agents.HeaderManipulationAction{Set: []agents.HeaderValue{{Name: "x-token", Value: "injected"}}}}, tcpAction: agents.TCPActionDeny, status: 403},
		{name: "bypass skips TCP deny", action: agents.SecurityRuleActions{Bypass: true}, tcpAction: agents.TCPActionDeny},
		{name: "block wins over TCP allow", action: agents.SecurityRuleActions{Block: &agents.BlockAction{StatusCode: 451}}, tcpAction: agents.TCPActionAllow, status: 451},
		{name: "TCP allow pins address", tcpAction: agents.TCPActionAllow},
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
			if tc.action.Bypass || tc.action.Block != nil || tc.action.HeaderManipulation != nil {
				spec.Rules = []agents.SecurityRule{
					{Name: "http", Match: []agents.RuleMatch{{Domains: []string{"*"}}}, Actions: tc.action},
				}
			}
			store.ProfileSet(
				&agents.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: "profile", Namespace: "ns"}, Spec: spec},
			)
			targets := egressauthz.NewAggregate(dns.NewClient(nil, 0))
			srv := NewServer(ServerDeps{
				Registrations:    regs,
				Resolve:          securityprofile.NewResolver(store, regs, nil, targets),
				AuthorizeRequest: targets.Authorize,
			})
			state := newStreamState()
			headers := makeRequestHeaders("10.1.2.3:443", "/", "GET")
			responses, err := srv.HandleRequestHeaders(
				t.Context(),
				headers,
				makeAttrsWithLabels("ns", "pod", ""),
				state,
			)
			if err != nil {
				t.Fatal(err)
			}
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

// A checkpoint must fail locally just like final authorization; a transport
// error could let Envoy continue when failureModeAllow is enabled.
func TestTCPCheckpointResolutionFailureReturnsLocalReply(t *testing.T) {
	regs, err := filter.Build(bypass.Definition())
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []error{errors.New("private DNS failure"), context.DeadlineExceeded} {
		for _, checkpoint := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/checkpoint=%v", failure, checkpoint), func(t *testing.T) {
				store := profilestore.MakeFakeStore(regs...)
				spec := agents.SecurityProfileSpec{}
				if checkpoint {
					spec.TCPRules = []agents.TCPRule{
						{
							Name:   "deny-all",
							Action: agents.TCPActionDeny,
							Match:  []agents.TCPMatch{{CIDRs: []string{"0.0.0.0/0"}}},
						},
					}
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
				if entry.Authorization == nil || entry.Authorization.Action != "error" ||
					entry.Authorization.Reason != filter.AuthorizationReasonResolutionFailed ||
					!strings.Contains(entry.Error, failure.Error()) {
					t.Fatalf("audit=%+v", entry)
				}
			})
		}
	}
}
