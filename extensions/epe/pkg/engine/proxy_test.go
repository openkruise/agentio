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

func TestProxyTerminatesRequestRules(t *testing.T) {
	first := upstreamproxy.Endpoint{Host: "first", Port: 80}
	selection := filter.Mutation{Route: &filter.RouteMutation{Proxy: &filter.ProxySelection{Endpoint: first}}}
	e, units := routeTestEngine(
		t,
		&routeTestFilter{headers: filter.Bypass(selection)},
		&routeTestFilter{headers: filter.Stop(filter.Reply{Status: 403})},
	)
	r, err := e.EvalRequestHeaders(t.Context(), &filter.Stream{}, units)
	if err != nil || r.Disposition != DispositionBypassed ||
		r.Route == nil || r.Route.Proxy == nil || r.Route.Proxy.Endpoint != first {
		t.Fatalf("headers=%+v err=%v", r, err)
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
		&routeTestFilter{headers: filter.Bypass(m)},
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
