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
	"strconv"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/dns"
)

// Config changes the upstream authority, the request path, or both.
type Config struct {
	Authority string       `json:"authority,omitempty"`
	Path      *PathRewrite `json:"path,omitempty"`
}

// PathRewrite selects exactly one operation on the path before the query.
type PathRewrite struct {
	Value  string         `json:"value,omitempty"`
	Prefix *PrefixRewrite `json:"prefix,omitempty"`
}

// PrefixRewrite replaces the leading Match once, preserving the remaining bytes.
type PrefixRewrite struct {
	Match       string `json:"match"`
	Replacement string `json:"replacement"`
}

func parse(raw json.RawMessage) (Config, error) {
	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, err
	}
	if cfg.Authority == "" && cfg.Path == nil {
		return Config{}, fmt.Errorf("rewrite requires authority or path")
	}
	if cfg.Authority != "" {
		if err := validateAuthority(cfg.Authority); err != nil {
			return Config{}, err
		}
	}
	if p := cfg.Path; p != nil {
		if (p.Value != "") == (p.Prefix != nil) {
			return Config{}, fmt.Errorf("rewrite.path requires exactly one of value or prefix")
		}
		if p.Prefix == nil {
			if err := validatePath("value", p.Value); err != nil {
				return Config{}, err
			}
		} else {
			if err := validatePath("prefix.match", p.Prefix.Match); err != nil {
				return Config{}, err
			}
			if err := validatePath("prefix.replacement", p.Prefix.Replacement); err != nil {
				return Config{}, err
			}
		}
	}
	return cfg, nil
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
