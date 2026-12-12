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
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestProxyFirstExecutedAndLaterDeny(t *testing.T) {
	first := upstreamproxy.Endpoint{Host: "first", Port: 80}
	selection := func(endpoint upstreamproxy.Endpoint) filter.Mutation {
		return filter.Mutation{Route: &filter.RouteMutation{Proxy: &filter.ProxySelection{Endpoint: endpoint}}}
	}
	for _, tc := range []struct {
		name    string
		last    filter.Action
		blocked bool
	}{
		{"second proxy", filter.Continue(selection(upstreamproxy.Endpoint{Host: "second", Port: 443, RequireTLS: true})), false},
		{"later block", filter.Stop(filter.Reply{Status: 403}), true},
		{"later bypass", filter.Bypass(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, units := routeTestEngine(
				t,
				&routeTestFilter{headers: filter.Continue()},
				&routeTestFilter{headers: filter.Continue(selection(first))},
				&routeTestFilter{headers: tc.last},
			)
			r, err := e.EvalRequestHeaders(context.Background(), &filter.Stream{}, units)
			if err != nil {
				t.Fatal(err)
			}
			if tc.blocked {
				if r.Route != nil || r.Disposition != DispositionBlocked {
					t.Fatalf("denial retained proxy: %+v", r)
				}
				return
			}
			if r.Route == nil || r.Route.Proxy == nil || r.Route.Proxy.Endpoint != first {
				t.Fatalf("first selection lost: %+v", r.Route)
			}
		})
	}
}

func TestProxyPendingBodyDeny(t *testing.T) {
	m := filter.Mutation{
		Route: &filter.RouteMutation{
			Proxy: &filter.ProxySelection{Endpoint: upstreamproxy.Endpoint{Host: "first", Port: 80}},
		},
	}
	e, units := routeTestEngine(
		t,
		&routeTestFilter{headers: filter.NeedBody(), body: filter.Stop(filter.Reply{Status: 403})},
		&routeTestFilter{headers: filter.Continue(m)},
	)
	h, err := e.EvalRequestHeaders(context.Background(), &filter.Stream{}, units)
	if err != nil || !h.NeedsBody() {
		t.Fatalf("headers=%+v err=%v", h, err)
	}
	b, err := e.EvalRequestBody(context.Background(), &filter.Stream{}, h, filter.Body{Complete: true})
	if err != nil || b.Disposition != DispositionBlocked || b.Route != nil {
		t.Fatalf("body=%+v err=%v", b, err)
	}
}
