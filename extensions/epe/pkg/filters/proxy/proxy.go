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

// Package proxy selects an upstream without releasing the request.
package proxy

import (
	"context"
	"encoding/json"
	"strings"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// FilterName identifies the proxy action in the policy engine.
const FilterName = "proxy"

// Filter selects the configured upstream proxy for a matched request.
type Filter struct {
	filter.PassThrough
	endpoint upstreamproxy.Endpoint
}

// OnRequestHeaders selects the outlet and allows subsequent policy rules to run.
func (f *Filter) OnRequestHeaders(_ context.Context, stream *filter.Stream) (filter.Action, error) {
	if strings.EqualFold(stream.Request.Method, "CONNECT") {
		return filter.Stop(filter.Reply{Status: 403, Details: "agentio_proxy_client_tunnel_unsupported"}), nil
	}
	route := &filter.RouteMutation{Proxy: &filter.ProxySelection{Endpoint: f.endpoint}}
	return filter.Continue(filter.Mutation{Route: route}), nil
}

// Definition registers the request-header action that selects the proxy outlet.
func Definition() filter.Definition {
	return filter.Define(filter.Descriptor[upstreamproxy.Endpoint]{
		Name:   FilterName,
		Phases: filter.PhaseRequestHeaders,
		New: func(c filter.RuleConfig[upstreamproxy.Endpoint]) filter.Filter {
			return &Filter{endpoint: c.Cfg}
		},
	}, func(raw json.RawMessage) (upstreamproxy.Endpoint, error) {
		var action agents.ProxyAction
		if err := json.Unmarshal(raw, &action); err != nil {
			return upstreamproxy.Endpoint{}, err
		}
		return upstreamproxy.Parse(action.URL)
	})
}
