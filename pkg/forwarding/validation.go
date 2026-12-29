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

// Package forwarding validates route destinations and request rewrites.
package forwarding

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/openkruise/agentio/pkg/dns"
)

// NormalizeHost accepts an exact DNS name or an unscoped IP address.
func NormalizeHost(host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("must not include a zone")
		}
		return ip.Unmap().String(), nil
	}
	if err := dns.ValidateHost(host); err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")), nil
}

// RewriteSpec preserves the difference between an omitted field and an empty
// string until admission and EPE have checked the same rewrite contract.
type RewriteSpec struct {
	Authority *string      `json:"authority,omitempty"`
	Path      *PathRewrite `json:"path,omitempty"`
}

// PathRewrite selects a single transformation of the path before the query.
type PathRewrite struct {
	Value  *string        `json:"value,omitempty"`
	Prefix *PrefixRewrite `json:"prefix,omitempty"`
	Regex  *RegexRewrite  `json:"regex,omitempty"`
}

// PrefixRewrite replaces one literal prefix and preserves the remaining bytes.
type PrefixRewrite struct {
	Match       string `json:"match"`
	Replacement string `json:"replacement"`
}

// RegexRewrite expands Go captures from a whole-path match.
type RegexRewrite struct {
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
}

// Compile validates the rewrite and returns the matcher for the regex branch.
// Only EPE retains the matcher for use on requests.
func (s RewriteSpec) Compile() (*regexp.Regexp, error) {
	if s.Authority == nil && s.Path == nil {
		return nil, fmt.Errorf("rewrite requires authority or path")
	}
	if s.Authority != nil {
		if err := validateAuthority(*s.Authority); err != nil {
			return nil, err
		}
	}
	p := s.Path
	switch {
	case p == nil:
		return nil, nil
	case p.Value != nil && p.Prefix == nil && p.Regex == nil:
		return nil, ValidatePath("value", *p.Value)
	case p.Prefix != nil && p.Value == nil && p.Regex == nil:
		if err := ValidatePath("prefix.match", p.Prefix.Match); err != nil {
			return nil, err
		}
		return nil, ValidatePath("prefix.replacement", p.Prefix.Replacement)
	case p.Regex != nil && p.Value == nil && p.Prefix == nil:
		return compilePathRegex(p.Regex.Pattern, p.Regex.Replacement)
	default:
		return nil, fmt.Errorf("rewrite.path requires exactly one of value, prefix or regex")
	}
}

// ExpandString silently drops unknown captures. Check its greedy $name and
// ${name} references at projection time, including a lone or malformed $.
var replacementRef = regexp.MustCompile(`\$\$|\$\{[\pL\p{Nd}_]+\}|\$[\pL\p{Nd}_]*`)

// compilePathRegex checks references before any request can reach the rule.
func compilePathRegex(pattern, replacement string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("rewrite.path.regex.pattern is required")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("rewrite.path.regex.pattern: %w", err)
	}
	// A shorter first alternative must not hide a full match, e.g. /v1|/v1/chat.
	re.Longest()
	for _, ref := range replacementRef.FindAllString(replacement, -1) {
		if ref == "$$" {
			continue
		}
		name := strings.Trim(ref[1:], "{}")
		index, err := strconv.Atoi(name)
		if err != nil || strconv.Itoa(index) != name {
			index = re.SubexpIndex(name)
		}
		if index < 0 || index > re.NumSubexp() {
			return nil, fmt.Errorf("rewrite.path.regex.replacement: invalid capture reference %q", ref)
		}
	}
	// A leading capture can supply the slash. Check the expanded path again
	// at request time, when the actual contents of the captures are known.
	path := replacement
	if strings.HasPrefix(path, "$") && !strings.HasPrefix(path, "$$") {
		path = "/" + path
	}
	if err := ValidatePath("regex.replacement", path); err != nil {
		return nil, err
	}
	return re, nil
}

// validateAuthority requires a DNS name for upstream SNI and certificate verification.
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

// ValidatePath checks the absolute path before the query string.
func ValidatePath(field, path string) error {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " ?#") {
		return fmt.Errorf("rewrite.path.%s must be an absolute path without spaces, query or fragment", field)
	}
	if _, err := url.ParseRequestURI(path); err != nil {
		return fmt.Errorf("rewrite.path.%s: %w", field, err)
	}
	return nil
}
