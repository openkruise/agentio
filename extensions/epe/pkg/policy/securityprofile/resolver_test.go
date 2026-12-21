// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package securityprofile

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"testing"

	v1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	"istio.io/istio/pkg/test"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/block"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/inputs"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/features"
)

func TestResolverRejectsOnlyEffectiveTLSConnectionDeny(t *testing.T) {
	regs := claimAll(t, nil)
	denyRule := v1alpha1.SecurityRule{
		Name:  "deny",
		Match: []v1alpha1.RuleMatch{{Domains: []string{"*.example.com"}, Ports: []int32{8443}}},
		Actions: v1alpha1.SecurityRuleActions{
			TLS: &v1alpha1.TLSAction{Action: v1alpha1.TLSActionDeny},
		},
	}
	deny := compile(t, regs, "deny", "ns", "1", []v1alpha1.SecurityRule{denyRule, matchAllRule("later")})
	denyFromXDS, err := FromXDS(&securityv1.SecurityProfile{
		Name:       "deny",
		PolicyJson: []byte("{}"),
		SniPolicy:  deny.SNIPolicy,
	}, "", regs)
	if err != nil {
		t.Fatal(err)
	}
	inspect := compile(t, regs, "inspect", "ns", "1", []v1alpha1.SecurityRule{matchAllRule("inspect")})
	passthroughRule := denyRule
	passthroughRule.Name = "passthrough"
	passthroughRule.Actions.TLS = &v1alpha1.TLSAction{Action: v1alpha1.TLSActionPassthrough}
	passthrough := compile(t, regs, "passthrough", "ns", "1", []v1alpha1.SecurityRule{passthroughRule, denyRule})
	tcpAllow := &Profile{TCPMatcher: testTCPMatcher(t, &securityv1.TCPRule{
		Match:  []*securityv1.TCPMatch{{}},
		Action: securityv1.TCPAction_TCP_ACTION_ALLOW,
	})}
	terminated := &httpreq.TLSConnection{
		ServerName:  "API.example.com.",
		Destination: netip.MustParseAddrPort("192.0.2.1:8443"),
	}
	for _, tc := range []struct {
		name     string
		enabled  bool
		profiles []*Profile
		conn     *httpreq.TLSConnection
		blocked  bool
	}{
		{"SNI policy disabled", false, []*Profile{deny}, terminated, false},
		{"explicit deny from Kubernetes", true, []*Profile{deny}, terminated, true},
		{"explicit deny from xDS", true, []*Profile{denyFromXDS}, terminated, true},
		{"earlier termination wins", true, []*Profile{inspect, deny}, terminated, false},
		{"earlier passthrough wins", true, []*Profile{passthrough}, terminated, false},
		{"earlier TCP match ends SNI evaluation", true, []*Profile{tcpAllow, deny}, terminated, false},
		{"cleartext request", true, []*Profile{deny}, nil, false},
		{"original port misses", true, []*Profile{deny}, &httpreq.TLSConnection{
			ServerName:  terminated.ServerName,
			Destination: netip.MustParseAddrPort("192.0.2.1:443"),
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test.SetForTest(t, &features.EnableSNITrafficPolicy, tc.enabled)
			req := testRequest("api.example.com")
			req.Port = 443
			req.TLSConn = tc.conn
			resolve := NewResolver(benchStore{profiles: tc.profiles}, regs, nil, nil)
			res, err := resolve(t.Context(), subject.Subject{}, req)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.blocked {
				if len(res.Units) == 1 && res.Units[0].ID.Name == "tlsDeny" {
					t.Fatal("request denied by an ineffective TLS rule")
				}
				return
			}
			stream := &filter.Stream{
				RequestContext: filter.RequestContext{Request: *req},
				StreamRuntime:  filter.StreamRuntime{Info: filter.NewStreamInfo()},
			}
			result, err := engine.NewEngine(regs, 0).EvalRequestHeaders(t.Context(), stream, res.Units)
			if err != nil {
				t.Fatal(err)
			}
			if result.Disposition != engine.DispositionBlocked || result.Reply.Status != http.StatusForbidden {
				t.Fatalf("request disposition %v with reply %+v, want 403", result.Disposition, result.Reply)
			}
		})
	}
}

func TestConnectTLSDenyMatchesOnlyOuterProxy(t *testing.T) {
	test.SetForTest(t, &features.EnableSNITrafficPolicy, true)
	regs := claimAll(t, nil)
	req := testRequest("api.example.com")
	req.Method, req.Port = http.MethodConnect, 443
	req.TLSConn = &httpreq.TLSConnection{
		ServerName:  "proxy.example.com",
		Destination: netip.MustParseAddrPort("192.0.2.1:8443"),
	}
	for _, tc := range []struct {
		host   string
		port   int32
		denied bool
	}{
		{"proxy.example.com", 8443, true},
		{"api.example.com", 443, false},
		{"proxy.example.com", 443, false},
	} {
		profile := compile(t, regs, "deny", "ns", "1", []v1alpha1.SecurityRule{{
			Name:    "deny",
			Match:   []v1alpha1.RuleMatch{{Domains: []string{tc.host}, Ports: []int32{tc.port}}},
			Actions: v1alpha1.SecurityRuleActions{TLS: &v1alpha1.TLSAction{Action: v1alpha1.TLSActionDeny}},
		}})
		resolve := NewResolver(benchStore{profiles: []*Profile{profile}}, regs, nil, nil)
		res, err := resolve(t.Context(), subject.Subject{}, req)
		if err != nil {
			t.Fatal(err)
		}
		if denied := len(res.Units) == 1 && res.Units[0].ID.Name == "tlsDeny"; denied != tc.denied {
			t.Errorf("TLS deny for %s:%d = %v, want %v", tc.host, tc.port, denied, tc.denied)
		}
	}
}

func TestResolverInterleavesTCPCheckpointsAndPreservesAuditIDs(t *testing.T) {
	regs := claimAll(t, nil)
	profiles := []*Profile{
		compile(t, regs, "a", "ns", "1", []v1alpha1.SecurityRule{matchAllRule("first")}),
		compile(t, regs, "b", "ns", "1", []v1alpha1.SecurityRule{matchHostRule("miss", "other.example")}),
		compile(t, regs, "c", "ns", "1", []v1alpha1.SecurityRule{matchAllRule("last")}),
	}
	for _, profile := range profiles {
		profile.TCPMatcher = testTCPMatcher(t, &securityv1.TCPRule{
			Action: securityv1.TCPAction_TCP_ACTION_DENY,
			Match:  []*securityv1.TCPMatch{{Ports: []uint32{8443}}},
		})
	}
	resolve := NewResolver(benchStore{profiles: profiles}, regs, nil, nil)
	res, err := resolve(t.Context(), subject.Subject{}, testRequest("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if res.DestinationAuthorizer == nil {
		t.Fatal("TCP checkpoints require a final destination authorizer")
	}
	want := []filter.UnitID{
		{Scope: "ns/a", Name: "first", Ordinal: 0},
		{Scope: "ns/a", Name: "tcpRules", Ordinal: 1},
		{Scope: "ns/b", Name: "tcpRules", Ordinal: 2},
		{Scope: "ns/c", Name: "last", Ordinal: 3},
		{Scope: "ns/c", Name: "tcpRules", Ordinal: 4},
	}
	if len(res.Units) != len(want) {
		t.Fatalf("units=%d, want %d", len(res.Units), len(want))
	}
	for i, u := range res.Units {
		if u.ID != want[i] || (u.CheckRequest != nil) != (want[i].Name == "tcpRules") {
			t.Fatalf("unit %d: id=%+v checkpoint=%v, want %+v", i, u.ID, u.CheckRequest != nil, want[i])
		}
	}
	logger := res.StreamLogger.(*streamLogger)
	if len(logger.units) != 2 || logger.units[0].ID != want[0] || logger.units[1].ID != want[3] {
		t.Fatalf("audit units lost execution IDs: %+v", logger.units)
	}
}

// A matched resolution must carry the per-stream audit logger. Nothing else
// wires it: the logger left the static logger list when the units stopped
// travelling through StreamInfo.Metadata, so if the resolver forgets it, audit
// events silently never fire and only the end-to-end delivery tests notice.
func TestResolverSuppliesStreamLoggerWhenPolicyMatches(t *testing.T) {
	regs := claimAll(t, nil)

	p := compile(t, regs, "p", "ns", "1", []v1alpha1.SecurityRule{matchAllRule("r")})
	resolve := NewResolver(benchStore{profiles: []*Profile{p}}, regs, nil, nil)

	subject := subject.Subject{
		Workload: subject.Workload{
			UID:       "native:workload",
			Name:      "pod",
			Namespace: "ns",
			IP:        "192.0.2.1",
			Labels:    map[string]string{"app": "test"},
		},
		Sandbox: &subject.Sandbox{UID: "kruise:sandbox"},
	}
	res, err := resolve(context.Background(), subject, testRequest("example.com"))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(res.Units) != 1 {
		t.Fatalf("units = %d, want 1", len(res.Units))
	}
	if res.DestinationAuthorizer != nil {
		t.Fatal("HTTP-only profile installed a TCP destination authorizer")
	}
	wantWorkload := inputs.Workload{
		Name:      "pod",
		Namespace: "ns",
		IP:        "192.0.2.1",
		Labels:    map[string]string{"app": "test"},
	}
	if got := res.Units[0].Scope.Pod(); !reflect.DeepEqual(got, wantWorkload) {
		t.Fatalf("expression pod = %+v, want %+v", got, wantWorkload)
	}
	if res.StreamLogger == nil {
		t.Fatal("resolution carries no stream logger; audit events would never fire")
	}
}

// A projection failure fails the request closed, but the profile still
// matched and its audit entries still describe a stream worth recording —
// with result="error", which is exactly the case an operator writes an audit
// rule for. Returning the logger alongside the error keeps this symmetric
// with an engine-eval failure, which the adapter already audits.
func TestResolverSuppliesStreamLoggerWhenProjectionFails(t *testing.T) {
	boom := errors.New("malformed")
	regs, err := filter.Build(filter.Define(filter.Descriptor[string]{
		Name:   block.FilterName,
		Phases: filter.PhaseRequestHeaders,
		New:    func(filter.RuleConfig[string]) filter.Filter { return nopFilter{} },
	}, func(json.RawMessage) (string, error) { return "", boom }))
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	p := compile(t, regs, "p", "ns", "1", []v1alpha1.SecurityRule{matchAllRule("r")})
	resolve := NewResolver(benchStore{profiles: []*Profile{p}}, regs, nil, nil)

	res, err := resolve(context.Background(), subject.Subject{}, testRequest("example.com"))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the wrapped projection error", err)
	}
	if len(res.Units) != 0 {
		t.Errorf("units = %d, want 0: a failed projection must not be evaluated", len(res.Units))
	}
	if res.StreamLogger == nil {
		t.Fatal("resolution carries no stream logger; a resolve failure would never be audited")
	}
}

// The zero resolutions must stay zero: a nil logger is how the adapter knows
// there is nothing to log, and a non-nil logger over zero units would emit an
// empty audit pass for every unmatched request.
func TestResolverOmitsStreamLoggerWhenNothingMatches(t *testing.T) {
	regs := claimAll(t, nil)

	for _, tc := range []struct {
		name  string
		store benchStore
	}{
		{name: "no profiles match the pod", store: benchStore{}},
		{
			name:  "profile matches but no rule fires",
			store: benchStore{profiles: []*Profile{compile(t, regs, "p", "ns", "1", nil)}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolve := NewResolver(tc.store, regs, nil, nil)
			res, err := resolve(context.Background(), subject.Subject{}, testRequest("example.com"))
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if len(res.Units) != 0 {
				t.Fatalf("units = %d, want 0", len(res.Units))
			}
			if res.StreamLogger != nil {
				t.Fatalf("stream logger = %T, want nil when no policy applies", res.StreamLogger)
			}
		})
	}
}

// A nil sink must not reach the logger: NewResolver substitutes the no-op sink
// so callers that do not audit need no branch, and Enqueue never runs against
// a nil interface.
func TestResolverNilSinkBecomesNoop(t *testing.T) {
	regs := claimAll(t, nil)

	p := compile(t, regs, "p", "ns", "1", []v1alpha1.SecurityRule{matchAllRule("r")})
	resolve := NewResolver(benchStore{profiles: []*Profile{p}}, regs, nil, nil)

	res, err := resolve(context.Background(), subject.Subject{}, testRequest("example.com"))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	l, ok := res.StreamLogger.(*streamLogger)
	if !ok {
		t.Fatalf("stream logger = %T, want *streamLogger", res.StreamLogger)
	}
	if l.sink == nil {
		t.Fatal("nil sink was passed through; Enqueue would panic on a matched audit entry")
	}
}
