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

// Package route applies policy-defined request routing changes.
package route

import (
	"context"
	"math/rand/v2"
	"net/http"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// FilterName identifies the explicit upstream routing filter.
const FilterName = "route"

// Filter selects a connection destination without changing the HTTP request.
type Filter struct {
	filter.PassThrough
	cfg Config
}

// New borrows the immutable, projected destination table.
func New(rule filter.RuleConfig[Config]) filter.Filter {
	return &Filter{cfg: rule.Cfg}
}

// OnRequestHeaders selects once. Destination authorization resolves the chosen
// host and pins an allowed address before the gateway receives the route.
func (f *Filter) OnRequestHeaders(_ context.Context, st *filter.Stream) (filter.Action, error) {
	if strings.EqualFold(st.Request.Method, http.MethodConnect) {
		return filter.Stop(
			filter.Reply{Status: http.StatusForbidden, Details: "agentio_route_connect_unsupported"},
		), nil
	}
	selected := f.cfg.destinations[0]
	if len(f.cfg.destinations) > 1 {
		selected = f.cfg.pick(rand.Uint64N(f.cfg.total))
	}
	mutation := &filter.RouteMutation{Destination: &selected.target}
	if selected.address.IsValid() {
		mutation.Upstream = &filter.UpstreamTarget{Address: &selected.address}
	}
	return filter.Continue(filter.Mutation{Route: mutation}), nil
}

// Definition registers the internal route payload and its header handler.
func Definition() filter.Definition { return filter.Define(Descriptor(), parse) }

// Descriptor declares a fail-closed filter for request routing changes.
func Descriptor() filter.Descriptor[Config] {
	return filter.Descriptor[Config]{
		Name:    FilterName,
		Phases:  filter.PhaseRequestHeaders,
		OnError: filter.Always[Config](filter.FailClosed),
		New:     New,
	}
}
