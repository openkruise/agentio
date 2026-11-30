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

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// FilterName identifies the proxy action in the policy engine.
const FilterName = "proxy"

// Config defines a proxy outlet and the policy identity that owns it.
type Config struct {
	URL           string `json:"url"`
	ProfileUID    string `json:"-"`
	PolicyVersion string `json:"-"`
	RuleIndex     int    `json:"-"`
}

// Filter selects the configured upstream proxy for a matched request.
type Filter struct {
	filter.PassThrough
	selection filter.ProxySelection
}

// OnRequestHeaders selects the outlet and allows subsequent policy rules to run.
func (f *Filter) OnRequestHeaders(context.Context, *filter.Stream) (filter.Action, error) {
	selection := f.selection
	return filter.Continue(filter.Mutation{Route: &filter.RouteMutation{Proxy: &selection}}), nil
}

// Definition registers the request-header action that selects the proxy outlet.
func Definition() filter.Definition {
	return filter.Define(filter.Descriptor[Config]{
		Name:   FilterName,
		Phases: filter.PhaseRequestHeaders,
		New: func(c filter.RuleConfig[Config]) filter.Filter {
			return &Filter{
				selection: filter.ProxySelection{
					URL:           c.Cfg.URL,
					ProfileUID:    c.Cfg.ProfileUID,
					PolicyVersion: c.Cfg.PolicyVersion,
					RuleIndex:     c.Cfg.RuleIndex,
				},
			}
		},
	}, func(raw json.RawMessage) (Config, error) {
		var c Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return c, err
		}
		u, err := upstreamproxy.Parse(c.URL)
		if err != nil {
			return c, err
		}
		c.URL = u.String()
		return c, nil
	})
}
