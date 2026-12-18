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
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/dns"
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
type PrefixRewrite struct {
	Match       string `json:"match"`
	Replacement string `json:"replacement"`
}

// RegexRewrite expands Go regexp captures from a single whole-path match.
type RegexRewrite struct {
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	re          *regexp.Regexp
}

func parse(raw json.RawMessage) (Config, error) {
	// Distinguish omitted fields from empty strings before building the
	// request-time config. An explicit value always selects the value branch.
	var spec struct {
		Authority *string `json:"authority"`
		Path      *struct {
			Value  *string        `json:"value"`
			Prefix *PrefixRewrite `json:"prefix"`
			Regex  *RegexRewrite  `json:"regex"`
		} `json:"path"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return Config{}, err
	}
	if spec.Authority == nil && spec.Path == nil {
		return Config{}, fmt.Errorf("rewrite requires authority or path")
	}
	var cfg Config
	if spec.Authority != nil {
		if err := validateAuthority(*spec.Authority); err != nil {
			return Config{}, err
		}
		cfg.Authority = *spec.Authority
	}
	if p := spec.Path; p != nil {
		branches := 0
		for _, set := range []bool{p.Value != nil, p.Prefix != nil, p.Regex != nil} {
			if set {
				branches++
			}
		}
		if branches != 1 {
			return Config{}, fmt.Errorf("rewrite.path requires exactly one of value, prefix or regex")
		}
		switch {
		case p.Value != nil:
			if err := validatePath("value", *p.Value); err != nil {
				return Config{}, err
			}
			cfg.Path = &PathRewrite{Value: *p.Value}
		case p.Prefix != nil:
			if err := validatePath("prefix.match", p.Prefix.Match); err != nil {
				return Config{}, err
			}
			if err := validatePath("prefix.replacement", p.Prefix.Replacement); err != nil {
				return Config{}, err
			}
			cfg.Path = &PathRewrite{Prefix: p.Prefix}
		case p.Regex != nil:
			if err := p.Regex.compile(); err != nil {
				return Config{}, err
			}
			cfg.Path = &PathRewrite{Regex: p.Regex}
		}
	}
	return cfg, nil
}

// ExpandString silently drops unknown captures. Check its greedy $name and
// ${name} references at projection time, including a lone or malformed $.
var replacementRef = regexp.MustCompile(`\$\$|\$\{[\pL\p{Nd}_]+\}|\$[\pL\p{Nd}_]*`)

func (r *RegexRewrite) compile() error {
	if r.Pattern == "" {
		return fmt.Errorf("rewrite.path.regex.pattern is required")
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return fmt.Errorf("rewrite.path.regex.pattern: %w", err)
	}
	// A shorter first alternative must not hide a full match, e.g. /v1|/v1/chat.
	re.Longest()
	for _, ref := range replacementRef.FindAllString(r.Replacement, -1) {
		if ref == "$$" {
			continue
		}
		name := strings.Trim(ref[1:], "{}")
		index, err := strconv.Atoi(name)
		if err != nil || strconv.Itoa(index) != name {
			index = re.SubexpIndex(name)
		}
		if index < 0 || index > re.NumSubexp() {
			return fmt.Errorf("rewrite.path.regex.replacement: invalid capture reference %q", ref)
		}
	}
	// A leading capture can supply the slash. Check the expanded path again
	// at request time, when the actual contents of the captures are known.
	path := r.Replacement
	if strings.HasPrefix(path, "$") && !strings.HasPrefix(path, "$$") {
		path = "/" + path
	}
	if err := validatePath("regex.replacement", path); err != nil {
		return err
	}
	r.re = re
	return nil
}

// The gateway uses the DNS name for upstream TLS SNI and certificate validation.
func validateAuthority(authority string) error {
	host, port, hasPort := strings.Cut(authority, ":")
	if hasPort {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("rewrite.authority port must be between 1 and 65535")
		}
	}
	if err := dns.ValidateHost(host); err != nil {
		return fmt.Errorf("rewrite.authority: %w", err)
	}
	return nil
}

func validatePath(field, path string) error {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " ?#") {
		return fmt.Errorf("rewrite.path.%s must be an absolute path without spaces, query or fragment", field)
	}
	if _, err := url.ParseRequestURI(path); err != nil {
		return fmt.Errorf("rewrite.path.%s: %w", field, err)
	}
	return nil
}

// Definition binds the filter's internal payload to its request-header handler.
func Definition() filter.Definition { return filter.Define(Descriptor(), parse) }
