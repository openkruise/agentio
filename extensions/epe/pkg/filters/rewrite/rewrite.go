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
	"github.com/openkruise/agentio/pkg/forwarding"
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

// OnRequestHeaders computes both mutations from the original request. A failed
// path rewrite must not forward credentials with only the authority rewritten.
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
		switch {
		case p.Prefix != nil:
			var ok bool
			tail, ok = strings.CutPrefix(req.Path, p.Prefix.Match)
			if !ok {
				return filter.Stop(
					filter.Reply{Status: http.StatusForbidden, Details: "agentio_rewrite_prefix_mismatch"},
				), nil
			}
			replacement = p.Prefix.Replacement
		case p.Regex != nil:
			r := p.Regex
			match := r.re.FindStringSubmatchIndex(req.Path)
			if match == nil || match[0] != 0 || match[1] != len(req.Path) {
				return filter.Stop(
					filter.Reply{Status: http.StatusForbidden, Details: "agentio_rewrite_regex_mismatch"},
				), nil
			}
			replacement = string(r.re.ExpandString(nil, r.Replacement, req.Path, match))
			if err := forwarding.ValidatePath("regex.replacement", replacement); err != nil {
				return filter.Stop(
					filter.Reply{Status: http.StatusForbidden, Details: "agentio_rewrite_invalid_path"},
				), nil
			}
		}
		// RawQuery preserves escaping and duplicate keys. Only :path can
		// distinguish an empty query from an absent query.
		if req.RawQuery != "" || strings.HasSuffix(req.Headers.Last(":path"), "?") {
			path = replacement + tail + "?" + req.RawQuery
		} else {
			path = replacement + tail
		}
	}

	if f.cfg.Authority == "" {
		return filter.Continue(filter.SetPath(path, false)), nil
	}
	if f.cfg.Path == nil {
		return filter.Continue(filter.SetHeader(":authority", f.cfg.Authority)), nil
	}
	return filter.Continue(filter.Mutation{HeaderOps: []filter.HeaderOp{
		{Kind: filter.HeaderSet, Name: ":authority", Value: f.cfg.Authority},
		{Kind: filter.HeaderSet, Name: ":path", Value: path},
	}}), nil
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
