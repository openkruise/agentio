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

package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	v1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
)

// HTTPMatchInput contains only the fields used by HTTP policy rules.
// Path is escaped, Port is the effective destination port, and header names
// are lowercase. Matching reads the original header and query value order.
type HTTPMatchInput struct {
	Host    string
	Port    int32
	Path    string
	Method  string
	Scheme  string
	Headers map[string][]string
	Query   url.Values
}

// pathMatcher is a pre-compiled path matcher for a single PathMatch entry.
type pathMatcher struct {
	Type  v1alpha1.PathMatchType
	Value string
	Re    *regexp.Regexp // non-nil only when Type == Regex
}

// stringMatcher is a pre-compiled string matcher for HeaderMatch / QueryParamMatch.
type stringMatcher struct {
	Name  string
	Type  v1alpha1.StringMatchType
	Value string
	Re    *regexp.Regexp // non-nil only when Type == Regex
}

// HTTPMatch holds pre-compiled matching information for a single v1alpha1.RuleMatch.
// It encapsulates domain, path, method, port, header, and query-param matching
// with regexps compiled once at profile load time.
type HTTPMatch struct {
	Domains     []string
	Paths       []pathMatcher
	Methods     []string
	Ports       []int32
	Schemes     []string
	Headers     []stringMatcher
	QueryParams []stringMatcher
}

// CompileHTTPMatch compiles a single match clause and rejects invalid patterns.
func CompileHTTPMatch(raw v1alpha1.RuleMatch) (HTTPMatch, error) {
	rm := HTTPMatch{
		Domains: raw.Domains,
		Methods: raw.Methods,
		Ports:   raw.Ports,
		Schemes: raw.Schemes,
	}

	for _, p := range raw.Paths {
		switch p.Type {
		case "", v1alpha1.PathMatchTypeExact, v1alpha1.PathMatchTypePrefix, v1alpha1.PathMatchTypeRegex:
		default:
			return HTTPMatch{}, fmt.Errorf("unsupported path match type %q", p.Type)
		}
		pm := pathMatcher{Type: p.Type, Value: p.Value}
		if p.Type == v1alpha1.PathMatchTypeRegex {
			re, err := regexp.Compile(p.Value)
			if err != nil {
				return HTTPMatch{}, fmt.Errorf("path regex %q: %w", p.Value, err)
			}
			pm.Re = re
		}
		rm.Paths = append(rm.Paths, pm)
	}

	for _, h := range raw.Headers {
		switch h.Type {
		case "", v1alpha1.StringMatchTypeExact, v1alpha1.StringMatchTypePrefix, v1alpha1.StringMatchTypeRegex:
		default:
			return HTTPMatch{}, fmt.Errorf("unsupported header match type %q", h.Type)
		}
		sm := stringMatcher{Name: strings.ToLower(h.Name), Type: h.Type, Value: h.Value}
		if h.Type == v1alpha1.StringMatchTypeRegex {
			re, err := regexp.Compile(h.Value)
			if err != nil {
				return HTTPMatch{}, fmt.Errorf("header %q regex %q: %w", h.Name, h.Value, err)
			}
			sm.Re = re
		}
		rm.Headers = append(rm.Headers, sm)
	}

	for _, q := range raw.QueryParams {
		switch q.Type {
		case "", v1alpha1.StringMatchTypeExact, v1alpha1.StringMatchTypePrefix, v1alpha1.StringMatchTypeRegex:
		default:
			return HTTPMatch{}, fmt.Errorf("unsupported query match type %q", q.Type)
		}
		sm := stringMatcher{Name: q.Name, Type: q.Type, Value: q.Value}
		if q.Type == v1alpha1.StringMatchTypeRegex {
			re, err := regexp.Compile(q.Value)
			if err != nil {
				return HTTPMatch{}, fmt.Errorf("queryParam %q regex %q: %w", q.Name, q.Value, err)
			}
			sm.Re = re
		}
		rm.QueryParams = append(rm.QueryParams, sm)
	}

	return rm, nil
}

// Matches checks if the request matches this compiled HTTPMatch condition.
// All specified sub-conditions must be satisfied (AND semantics).
func (rm *HTTPMatch) Matches(req *HTTPMatchInput) bool {
	if !rm.matchDomain(req.Host) {
		return false
	}
	if len(rm.Paths) > 0 && !rm.matchPath(req.Path) {
		return false
	}
	if len(rm.Methods) > 0 && !rm.matchMethod(req.Method) {
		return false
	}
	if len(rm.Ports) > 0 && !rm.matchPort(req.Port) {
		return false
	}
	if len(rm.Schemes) > 0 && !rm.matchScheme(req.Scheme) {
		return false
	}
	if len(rm.Headers) > 0 && !rm.matchHeaders(req.Headers) {
		return false
	}
	if len(rm.QueryParams) > 0 && !rm.matchQueryParams(req.Query) {
		return false
	}
	return true
}

func (rm *HTTPMatch) matchDomain(host string) bool {
	host = strings.TrimSuffix(host, ".")
	for _, domain := range rm.Domains {
		domain = strings.TrimSuffix(domain, ".")
		if domain == "*" {
			return true
		}
		if strings.HasPrefix(domain, "*.") {
			suffix := domain[1:]
			if len(host) > len(suffix) && strings.EqualFold(host[len(host)-len(suffix):], suffix) {
				return true
			}
			continue
		}
		if strings.EqualFold(host, domain) {
			return true
		}
	}
	return false
}

func (rm *HTTPMatch) matchPath(path string) bool {
	for i := range rm.Paths {
		pm := &rm.Paths[i]
		switch pm.Type {
		case v1alpha1.PathMatchTypeExact:
			if path == pm.Value {
				return true
			}
		// An empty type means the value never went through API-server
		// defaulting; follow the CRD's own default (Prefix) instead of
		// falling off the switch and never matching. The string matchers
		// below do the same with their Exact default.
		case "", v1alpha1.PathMatchTypePrefix:
			if strings.HasPrefix(path, pm.Value) {
				return true
			}
		case v1alpha1.PathMatchTypeRegex:
			// Re is non-nil by construction: CompileHTTPMatch rejects a
			// pattern it cannot compile, so there is no nil case to fall
			// through to.
			if pm.Re.MatchString(path) {
				return true
			}
		}
	}
	return false
}

func (rm *HTTPMatch) matchMethod(method string) bool {
	for _, m := range rm.Methods {
		if strings.EqualFold(method, m) {
			return true
		}
	}
	return false
}

func (rm *HTTPMatch) matchPort(port int32) bool {
	return port != 0 && slices.Contains(rm.Ports, port)
}

func (rm *HTTPMatch) matchScheme(scheme string) bool {
	for _, s := range rm.Schemes {
		if strings.EqualFold(s, scheme) {
			return true
		}
	}
	return false
}

func (rm *HTTPMatch) matchHeaders(reqHeaders map[string][]string) bool {
	for i := range rm.Headers {
		h := &rm.Headers[i]
		values := reqHeaders[h.Name]
		if len(values) == 0 || !h.matchValue(values[len(values)-1]) {
			return false
		}
	}
	return true
}

func (sm *stringMatcher) matchValue(val string) bool {
	switch sm.Type {
	case "", v1alpha1.StringMatchTypeExact:
		return val == sm.Value
	case v1alpha1.StringMatchTypePrefix:
		return strings.HasPrefix(val, sm.Value)
	case v1alpha1.StringMatchTypeRegex:
		// Non-nil by construction — see matchPath.
		return sm.Re.MatchString(val)
	default:
		return false
	}
}

func (rm *HTTPMatch) matchQueryParams(query url.Values) bool {
	for i := range rm.QueryParams {
		q := &rm.QueryParams[i]
		vals, ok := query[q.Name]
		if !ok || len(vals) == 0 {
			return false
		}
		if !q.matchValue(vals[0]) {
			return false
		}
	}
	return true
}

// HTTPMatches holds a rule's alternative match clauses in declaration order.
type HTTPMatches []HTTPMatch

// CompileHTTPMatches compiles all clauses before a rule can be evaluated.
func CompileHTTPMatches(rule v1alpha1.SecurityRule) (HTTPMatches, error) {
	var matches HTTPMatches
	for j, m := range rule.Match {
		cm, err := CompileHTTPMatch(m)
		if err != nil {
			return nil, fmt.Errorf("rule %q match %d: %w", rule.Name, j, err)
		}
		matches = append(matches, cm)
	}
	return matches, nil
}

// MatchingIndex returns the first matching clause, or -1 if no clause matches.
func (matches HTTPMatches) MatchingIndex(req *HTTPMatchInput) int {
	for i := range matches {
		if matches[i].Matches(req) {
			return i
		}
	}
	return -1
}
