// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package admin

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	"golang.org/x/net/http/httpguts"
	"google.golang.org/protobuf/proto"

	security "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/diagnosis"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
	"github.com/openkruise/agentio/pkg/validation"
)

type simulationRequest struct {
	SandboxUID   string            `json:"sandboxUID,omitempty"`
	InspectionID string            `json:"inspectionID"`
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Destination  string            `json:"destination,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

func (s simulationRequest) matchInput(ctx context.Context) (policy.HTTPMatchInput, error) {
	u, err := url.ParseRequestURI(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		strings.Contains(s.URL, "#") {
		return policy.HTTPMatchInput{}, fmt.Errorf("expected an absolute HTTP(S) URL without userinfo or fragment")
	}
	if !httpguts.ValidHeaderFieldName(s.Method) || strings.EqualFold(s.Method, "CONNECT") {
		return policy.HTTPMatchInput{}, fmt.Errorf("expected an HTTP method for a post-TLS HTTP request")
	}
	port, err := s.destinationPort(u)
	if err != nil {
		return policy.HTTPMatchInput{}, err
	}
	headers := make(map[string][]string, len(s.Headers))
	for name, value := range s.Headers {
		key := strings.ToLower(name)
		if !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) {
			return policy.HTTPMatchInput{}, fmt.Errorf("invalid HTTP header")
		}
		if _, ok := headers[key]; ok {
			return policy.HTTPMatchInput{}, fmt.Errorf("duplicate header %q", key)
		}
		headers[key] = []string{value}
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		// As in EPE, valid pairs still participate in matching.
		slog.DebugContext(ctx, "using partial query for request simulation", "error", err)
	}
	return policy.HTTPMatchInput{
		Host:    u.Hostname(),
		Port:    port,
		Path:    cmp.Or(u.EscapedPath(), "/"),
		Method:  s.Method,
		Scheme:  u.Scheme,
		Headers: headers,
		Query:   query,
	}, nil
}

func (s simulationRequest) destinationPort(u *url.URL) (int32, error) {
	if s.Destination != "" {
		addr, err := netip.ParseAddrPort(s.Destination)
		if err != nil || addr.Port() == 0 {
			return 0, fmt.Errorf("destination must be an IP:port")
		}
		return int32(addr.Port()), nil
	}
	if raw := u.Port(); raw != "" {
		port, err := strconv.ParseUint(raw, 10, 16)
		// EPE infers the scheme port when the authority has no usable port.
		if err == nil && port > 0 {
			return int32(port), nil
		}
	}
	if u.Scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

type traceStep struct {
	Policy  int      `json:"policy"`
	Rule    string   `json:"rule,omitempty"`
	TCP     bool     `json:"tcp,omitempty"`
	Match   *int     `json:"match,omitempty"`
	Outcome string   `json:"outcome"`
	Actions []string `json:"actions,omitempty"`
}

type httpTrace struct {
	Outcome string      `json:"outcome"`
	Status  int         `json:"status,omitempty"`
	Steps   []traceStep `json:"steps"`
}

type inspection struct {
	report   sandboxReport
	profiles []*simulationProfile
}

type simulationProfile struct {
	rules []simulationRule
	tcp   bool
	issue string
}

type simulationRule struct {
	name    string
	matches policy.HTTPMatches
	actions []string
	outcome string
	status  int
}

// Compile once, before the display copy is redacted. Keep only the matching
// criteria and the static outcome, never the original action payloads.
func compileSimulation(src *security.SecurityProfile, spec agents.SecurityProfileSpec) *simulationProfile {
	profile := model.SecurityProfile{
		Name:      src.Name,
		Namespace: src.Namespace,
		Global:    src.Namespace == "",
		Spec:      spec,
	}
	if src.Name == "" || len(validation.ValidateSecurityProfile(profile)) > 0 ||
		policy.NormalizeTCPPolicy(proto.CloneOf(src.TcpPolicy)) != nil {
		return &simulationProfile{issue: "invalidPublishedProfile"}
	}
	result := &simulationProfile{tcp: len(src.TcpPolicy.GetRules()) > 0}
	for _, raw := range spec.Rules {
		if raw.Actions.TLS != nil {
			continue
		}
		matches, err := policy.CompileHTTPMatches(raw)
		if err != nil {
			return &simulationProfile{issue: "invalidPublishedProfile"}
		}
		rule := simulationRule{name: raw.Name, matches: matches}
		rule.project(raw.Actions)
		result.rules = append(result.rules, rule)
	}
	return result
}

// Follow the published action order. Stop at the first terminal action or
// one that depends on runtime data, without loading executable filters.
func (r *simulationRule) project(a agents.SecurityRuleActions) {
	r.outcome = "runtime"
	switch {
	case a.Bypass:
		r.actions = []string{"bypass"}
		r.outcome = "bypass"
		return
	case a.Block != nil:
		r.actions = []string{"block"}
		r.outcome = "blocked"
		r.status = cmp.Or(int(a.Block.StatusCode), http.StatusForbidden)
		return
	case a.MCPToolPolicy != nil:
		r.actions = []string{"mcpacl"}
		return
	}
	if h := a.HeaderManipulation; h != nil {
		r.actions = append(r.actions, "headermutation")
		for _, header := range h.Set {
			if strings.Contains(header.Value, "{{") || strings.Contains(header.Value, "<no value>") ||
				!httpguts.ValidHeaderFieldValue(header.Value) {
				return
			}
		}
	}
	switch token := a.TokenTransformation; {
	case a.HTTPCallout != nil:
		r.actions = append(r.actions, "httpcallout")
	case token != nil && !token.Disabled:
		if token.Type == agents.TokenTransformationTypeOAuth2 {
			r.actions = append(r.actions, "oauth2")
		} else {
			r.actions = append(r.actions, "tokentransform")
		}
	default:
		r.outcome = "matched"
	}
}

type sandboxReport struct {
	diagnosis.Sandbox
	InspectionID string            `json:"inspectionID"`
	Policies     []publishedPolicy `json:"policies"`
}

func (p *inspection) initialTrace(sandboxUID string) httpTrace {
	trace := httpTrace{Outcome: p.report.State, Steps: []traceStep{}}
	if trace.Outcome != "published" {
		return trace
	}
	trace.Outcome = "noProfiles"
	for i, profile := range p.profiles {
		if scope := p.report.Policies[i].SandboxUID; scope != "" && scope != sandboxUID {
			continue
		}
		if profile == nil {
			continue
		}
		if issue := profile.issue; issue != "" {
			trace.Outcome = issue
			trace.Steps = append(trace.Steps, traceStep{Policy: i, Outcome: issue})
			return trace
		}
		trace.Outcome = "destinationAuthorization"
	}
	return trace
}

// Simulate against the pinned publication without running filters or calling providers.
func (p *inspection) simulate(req policy.HTTPMatchInput, sandboxUID string) httpTrace {
	trace := p.initialTrace(sandboxUID)
	if trace.Outcome != "destinationAuthorization" {
		return trace
	}
	for i, profile := range p.profiles {
		if scope := p.report.Policies[i].SandboxUID; profile == nil || (scope != "" && scope != sandboxUID) {
			continue
		}
		for _, rule := range profile.rules {
			step := traceStep{Policy: i, Rule: rule.name, Outcome: "notMatched"}
			match := rule.matches.MatchingIndex(&req)
			if match >= 0 {
				step.Match = &match
			}
			switch {
			case trace.Outcome == "blocked" || trace.Outcome == "bypass":
				step.Outcome = "skipped"
			case match < 0:
			case trace.Outcome == "runtime":
				step.Outcome = "conditional"
			default:
				step.Outcome, step.Actions = rule.outcome, rule.actions
				if rule.outcome != "matched" {
					trace.Outcome, trace.Status = rule.outcome, rule.status
				}
			}
			trace.Steps = append(trace.Steps, step)
		}
		if profile.tcp {
			// EPE interleaves destination checkpoints with profile actions.
			step := traceStep{Policy: i, Rule: "tcpRules", TCP: true, Outcome: "runtime"}
			switch trace.Outcome {
			case "blocked", "bypass":
				step.Outcome = "skipped"
			case "runtime":
				step.Outcome = "conditional"
			default:
				trace.Outcome = "runtime"
			}
			trace.Steps = append(trace.Steps, step)
		}
	}
	return trace
}
