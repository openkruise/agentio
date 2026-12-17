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

// Package rewrite changes the upstream authority and path of an HTTP request.
package rewrite

import (
	"context"
	"net/http"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// FilterName identifies the rewrite action in a rule's filter payloads.
const FilterName = "rewrite"

// Filter applies one immutable rewrite configuration.
type Filter struct {
	filter.PassThrough
	cfg Config
}

// New binds the configuration already validated during projection.
func New(rule filter.RuleConfig[Config]) filter.Filter {
	return &Filter{cfg: rule.Cfg}
}

// OnRequestHeaders computes both mutations from the original request. A prefix
// mismatch must not forward credentials with only the authority rewritten.
func (f *Filter) OnRequestHeaders(_ context.Context, st *filter.Stream) (filter.Action, error) {
	req := &st.Request
	if strings.EqualFold(req.Method, http.MethodConnect) {
		return filter.Stop(
			filter.Reply{Status: http.StatusForbidden, Details: "agentio_rewrite_connect_unsupported"},
		), nil
	}

	var path string
	if p := f.cfg.Path; p != nil {
		replacement, tail := p.Value, ""
		if prefix := p.Prefix; prefix != nil {
			var ok bool
			tail, ok = strings.CutPrefix(req.Path, prefix.Match)
			if !ok {
				return filter.Stop(
					filter.Reply{Status: http.StatusForbidden, Details: "agentio_rewrite_prefix_mismatch"},
				), nil
			}
			replacement = prefix.Replacement
		}
		// RawQuery preserves escaping and duplicate keys. Only :path can
		// distinguish an empty query from an absent query.
		if req.RawQuery != "" || strings.HasSuffix(req.Headers.Last(":path"), "?") {
			path = replacement + tail + "?" + req.RawQuery
		} else {
			path = replacement + tail
		}
	}

	mutations := make([]filter.Mutation, 0, 2)
	if f.cfg.Authority != "" {
		mutations = append(mutations, filter.SetHeader(":authority", f.cfg.Authority))
	}
	if f.cfg.Path != nil {
		mutations = append(mutations, filter.SetPath(path, false))
	}
	return filter.Continue(mutations...), nil
}

// Descriptor registers a non-terminal header-only filter.
func Descriptor() filter.Descriptor[Config] {
	return filter.Descriptor[Config]{
		Name:    FilterName,
		Phases:  filter.PhaseRequestHeaders,
		OnError: filter.Always[Config](filter.FailClosed),
		New:     New,
	}
}
