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

package rewrite

import (
	"bytes"
	"encoding/json"
	"regexp"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/forwarding"
)

// Config changes the upstream authority, the request path, or both.
// Authority is a DNS name with an optional port. The scheme is unchanged.
type Config struct {
	Authority string       `json:"authority,omitempty"`
	Path      *PathRewrite `json:"path,omitempty"`
}

// PathRewrite selects exactly one operation on the path before the query.
type PathRewrite struct {
	Value  string         `json:"value,omitempty"`
	Prefix *PrefixRewrite `json:"prefix,omitempty"`
	Regex  *RegexRewrite  `json:"regex,omitempty"`
}

// PrefixRewrite replaces the case-sensitive string prefix once, preserving
// the remaining bytes. Include a trailing slash to match a directory.
type PrefixRewrite = forwarding.PrefixRewrite

// RegexRewrite expands Go regexp captures from a single whole-path match.
type RegexRewrite struct {
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	re          *regexp.Regexp
}

func parse(raw json.RawMessage) (Config, error) {
	var spec forwarding.RewriteSpec
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return Config{}, err
	}
	re, err := spec.Compile()
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if spec.Authority != nil {
		cfg.Authority = *spec.Authority
	}
	if p := spec.Path; p != nil {
		cfg.Path = &PathRewrite{Prefix: p.Prefix}
		if p.Value != nil {
			cfg.Path.Value = *p.Value
		}
		if r := p.Regex; r != nil {
			cfg.Path.Regex = &RegexRewrite{Pattern: r.Pattern, Replacement: r.Replacement, re: re}
		}
	}
	return cfg, nil
}

// Definition binds the filter's internal payload to its request-header handler.
func Definition() filter.Definition { return filter.Define(Descriptor(), parse) }
