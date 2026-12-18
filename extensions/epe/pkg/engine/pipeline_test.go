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

package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

type routeObserver struct {
	filter.PassThrough
	headers filter.StreamRuntime
	body    filter.StreamRuntime
}

func (f *routeObserver) OnRequestHeaders(_ context.Context, st *filter.Stream) (filter.Action, error) {
	f.headers = st.StreamRuntime
	return filter.NeedBody(filter.SetHeader("host", "models.example")), nil
}

func (f *routeObserver) OnRequestBody(_ context.Context, st *filter.Stream, _ filter.Body) (filter.Action, error) {
	f.body = st.StreamRuntime
	return filter.Continue(), nil
}

func TestRequestPipelinePreservesSelectionThroughAuthorizationAndBody(t *testing.T) {
	for _, mode := range []string{"inline", "buffered"} {
		t.Run(mode, func(t *testing.T) {
			choice := filter.RouteSelection{
				Destination: filter.RouteDestination{Host: "b.internal", Port: 9443},
				Weight:      20,
			}
			var calls []string
			observer := &routeObserver{}
			regs := buildRegs(t, []regSpec{
				{
					name: "route",
					make: func(filter.RuleConfig[string]) filter.Filter {
						calls = append(calls, "route")
						return &routeTestFilter{headers: filter.Continue(filter.Mutation{
							Route: &filter.RouteMutation{Selection: &choice},
						})}
					},
				},
				{
					name:       "observer",
					make:       func(filter.RuleConfig[string]) filter.Filter { return observer },
					phases:     filter.PhaseRequestHeaders | filter.PhaseRequestBody | filter.PhaseResponseHeaders,
					subscribes: subscribesTo(filter.PhaseResponseHeaders),
				},
			})
			pin := netip.MustParseAddrPort("192.0.2.2:9443")
			units := unitsFor([][]string{{"select", "inspect"}, {"", ""}})
			units[1].CheckRequest = func(_ context.Context, view *filter.Stream) (filter.Action, error) {
				calls = append(calls, "checkpoint")
				if *view.Route != choice || view.Request.Host != "models.example" || view.Upstream != nil {
					t.Fatalf("wrong target at checkpoint: %+v", view)
				}
				return filter.Bypass(routeMutation(pin.String(), false)), nil
			}
			p := RequestPipeline{
				Rules: NewEngine(regs, 0),
				ResolveContext: func(_ context.Context, request filter.RequestContext) (filter.RequestContext, error) {
					calls = append(calls, "context")
					request.Caller.Subject.Workload.Name = "resolved"
					return request, nil
				},
				ResolvePolicy: func(_ context.Context, who subject.Subject, req *httpreq.HTTPRequest) (Resolution, error) {
					calls = append(calls, "bind")
					if who.Workload.Name != "resolved" || req.Host != "original.example" {
						t.Fatalf("wrong binding inputs: %+v %s", who, req.Host)
					}
					return Resolution{Units: units}, nil
				},
				Authorize: func(_ context.Context, view *filter.Stream) (*filter.UpstreamTarget, *filter.Reply, error) {
					calls = append(calls, "authorize")
					if *view.Route != choice || *view.Upstream.Address != pin || observer.body.Route != nil {
						t.Fatalf("unexpected state at final authorization: %+v", view)
					}
					return view.Upstream, nil, nil
				},
			}
			st := &filter.Stream{}
			st.Caller.Subject.Workload.UID = "workload"
			st.Request.Host = "original.example"
			st.Upstream = routeMutation("192.0.2.1:443", false).Route.Upstream
			var opts []RequestOption
			if mode == "inline" {
				opts = append(opts, WithAvailableRequestBody(filter.Body{Complete: true}))
			}
			h, err := p.ProcessHeaders(t.Context(), st, opts...)
			if err != nil || h.NeedsBody() != (mode == "buffered") || h.Disposition != DispositionBypassed ||
				h.Subscriptions != filter.PhaseResponseHeaders || h.AuthorizationPin {
				t.Fatalf("headers=%+v err=%v", h, err)
			}
			if h.NeedsBody() {
				b, err := p.ProcessBody(t.Context(), st, h, []byte("payload"))
				if err != nil || b.Route != h.Route || b.Disposition != DispositionBypassed {
					t.Fatalf("body=%+v err=%v", b, err)
				}
			}
			if want := []string{"context", "bind", "route", "checkpoint", "authorize"}; !slices.Equal(calls, want) {
				t.Fatalf("calls=%v want=%v", calls, want)
			}
			if *observer.headers.Route != choice || observer.headers.Upstream != nil ||
				*observer.body.Route != choice || *observer.body.Upstream.Address != pin ||
				*h.Route.Selection != choice || *h.Route.Upstream.Address != pin {
				t.Fatalf("headers=%+v body=%+v route=%+v", observer.headers, observer.body, h.Route)
			}
			if st.Request.Host != "original.example" || st.Route != nil ||
				st.Upstream.Address.String() != "192.0.2.1:443" {
				t.Fatal("request processing changed the original matching inputs")
			}
		})
	}
}

func TestRequestPipelineAuthorizesEmptyWalkWithoutAudit(t *testing.T) {
	p := RequestPipeline{
		Rules: NewEngine(nil, 0),
		Authorize: func(context.Context, *filter.Stream) (*filter.UpstreamTarget, *filter.Reply, error) {
			return nil, nil, errors.New("resolution failed")
		},
	}
	h, err := p.ProcessHeaders(t.Context(), &filter.Stream{})
	if err != nil || h.Disposition != DispositionBlocked || h.Reply.Status != 500 ||
		h.Reply.Details != "epe_request_authorization_failed" {
		t.Fatalf("headers=%+v err=%v", h, err)
	}
}

func TestRequestPipelineRejectsInlineBodyRouteChangeWithoutPublishingHeaders(t *testing.T) {
	rules, units := routeTestEngine(t, &routeTestFilter{
		headers: filter.NeedBody(filter.SetHeader("x-pending", "pending")),
		body:    filter.Continue(filter.SetHeader(":authority", "other.example")),
	})
	p := RequestPipeline{
		Rules: rules,
		ResolvePolicy: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (Resolution, error) {
			return Resolution{Units: units}, nil
		},
	}
	st := &filter.Stream{}
	st.Caller.Subject.Workload.UID = "workload"
	h, err := p.ProcessHeaders(t.Context(), st, WithAvailableRequestBody(filter.Body{Complete: true}))
	if err == nil || h != nil {
		t.Fatalf("inline body contract failure should return only the error, got headers=%+v err=%v", h, err)
	}
}
