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

package route_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/rewrite"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/route"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
	"github.com/openkruise/agentio/pkg/dns"
)

func routeHarness(t *testing.T, targets []string, buffered bool, denyBody bool) *enginetest.Harness {
	t.Helper()
	definitions := []filter.Definition{route.Definition()}
	if buffered {
		definitions = append(definitions, enginetest.BodyGate())
	}
	regs, err := filter.Build(definitions...)
	if err != nil {
		t.Fatal(err)
	}
	units := make([]engine.Unit, len(targets))
	for i, target := range targets {
		addr := netip.MustParseAddrPort(target)
		raw := fmt.Sprintf(`{"destinations":[{"host":%q,"port":%d}]}`, addr.Addr().String(), addr.Port())
		row, errs := filter.Project(regs, map[string]json.RawMessage{route.FilterName: json.RawMessage(raw)})
		if errs[0] != nil {
			t.Fatal(errs[0])
		}
		units[i] = engine.Unit{ID: filter.UnitID{Scope: "default/routes", Name: "target", Ordinal: i}, Cfgs: row}
	}
	if buffered {
		units[len(units)-1].Cfgs[1] = denyBody
	}
	return enginetest.New(t, enginetest.Options{
		Registrations:    regs,
		AuthorizeRequest: egressauthz.NewAggregate(nil).Authorize,
		Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{Units: units}, nil
		},
	})
}

func routeRequest() *enginetest.RequestBuilder {
	return enginetest.NewRequest("GET", "api.example.com:443", "/v1").
		Workload("default", "sandbox", nil)
}

func TestScenario_RouteTargetReachesWire(t *testing.T) {
	for _, address := range []string{"192.0.2.10:8443", "[2001:db8::10]:8443"} {
		t.Run(address, func(t *testing.T) {
			h := routeHarness(t, []string{address}, false, false)
			v := h.Run(t, routeRequest())
			response := v.RequireUpstream(t, address)
			v.RequireOutcome(t, "mutated")
			if response.GetRequestHeaders() == nil || response.GetRequestHeaders().GetResponse().GetClearRouteCache() ||
				len(v.RequestHeaderOps) != 0 {
				t.Fatalf("route changed headers/cache or wrong phase: %v", v.Raw)
			}
		})
	}
}

func TestScenario_RouteMergesMatchingTargetsAndRejectsConflicts(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		name, second := "same", "192.0.2.10:443"
		if conflict {
			name, second = "conflict", "192.0.2.20:443"
		}
		t.Run(name, func(t *testing.T) {
			h := routeHarness(t, []string{"192.0.2.10:443", second}, false, false)
			v := h.Run(t, routeRequest())
			if conflict {
				if v.Err == nil {
					t.Fatal("conflicting routes must fail processing")
				}
				v.RequireNoUpstream(t)
			} else {
				v.RequireUpstream(t, "192.0.2.10:443")
			}
		})
	}
}

func TestScenario_RouteSelectedBeforeBufferedDecision(t *testing.T) {
	for _, deny := range []bool{false, true} {
		name := "allow"
		if deny {
			name = "deny"
		}
		t.Run(name, func(t *testing.T) {
			h := routeHarness(t, []string{"192.0.2.10:443"}, true, deny)
			v := h.Run(t, routeRequest().Body([]byte("payload")))
			if v.ModeOverride == nil || len(v.Raw) != 2 {
				t.Fatalf("expected buffered header/body exchange: %v", v.Raw)
			}
			enginetest.ParseVerdict(v.Raw[:1], v.Err).RequireUpstream(t, "192.0.2.10:443")
			body := enginetest.ParseVerdict(v.Raw[1:], v.Err)
			if deny {
				body.RequireBlocked(t, 403)
				body.RequireNoUpstream(t)
			} else {
				response := body.RequireUpstream(t, "192.0.2.10:443")
				if response.GetRequestBody() == nil || response.GetRequestBody().GetResponse().GetClearRouteCache() {
					t.Fatalf("body completion changed the selected route: %v", v.Raw)
				}
			}
		})
	}
}

func TestRouteRejectsConnect(t *testing.T) {
	h := routeHarness(t, []string{"192.0.2.10:443"}, false, false)
	v := h.Run(t, enginetest.NewRequest("CONNECT", "api.example:443", "/").Workload("default", "agent", nil))
	v.RequireBlocked(t, 403)
	v.RequireNoUpstream(t)
}

func TestWeightedRouteWithRewriteAndBodyCheck(t *testing.T) {
	regs, err := filter.Build(enginetest.BodyGate(), route.Definition(), rewrite.Definition())
	if err != nil {
		t.Fatal(err)
	}
	cfgs, errs := filter.Project(regs, map[string]json.RawMessage{
		"bodycheck": json.RawMessage(`{}`),
		route.FilterName: json.RawMessage(`{"destinations":[
			{"host":"a.internal","port":8443,"weight":80},
			{"host":"b.internal","port":9443,"weight":20}
		]}`),
		rewrite.FilterName: json.RawMessage(`{
			"authority":"llm.example","path":{"prefix":{"match":"/","replacement":"/openai/"}}
		}`),
	})
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var selected string
	client := dns.NewClient(
		dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
			if selected != "" {
				t.Fatalf("resolved a second destination %q after selecting %q", host, selected)
			}
			switch host {
			case "a.internal":
				selected = "192.0.2.10:8443"
			case "b.internal":
				selected = "192.0.2.20:9443"
			default:
				t.Fatalf("unexpected DNS lookup for %q", host)
			}
			return dns.LookupResult{Addresses: []netip.Addr{netip.MustParseAddrPort(selected).Addr()}}, nil
		}),
		time.Second,
	)
	h := enginetest.New(t, enginetest.Options{
		Registrations: regs,
		Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{Units: []engine.Unit{{Cfgs: cfgs}}}, nil
		},
		AuthorizeRequest: egressauthz.NewAggregate(client).Authorize,
	})
	v := h.Run(t, enginetest.NewRequest("POST", "api.example", "/v1/responses?stream=true").
		Scheme("https").Workload("default", "agent", nil).Body([]byte("payload")))
	if v.Err != nil || len(v.Raw) != 2 || selected == "" {
		t.Fatalf("expected one route across headers and body: %v, %v", v.Err, v.Raw)
	}
	enginetest.ParseVerdict(v.Raw[:1], nil).RequireUpstream(t, selected)
	body := enginetest.ParseVerdict(v.Raw[1:], nil)
	body.RequireUpstream(t, selected)
	body.RequireHeader(t, ":authority", "llm.example")
	body.RequireHeader(t, ":path", "/openai/v1/responses?stream=true")
}
