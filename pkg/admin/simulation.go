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
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"golang.org/x/net/http/httpguts"

	security "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc/attributes"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/block"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/bypass"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/headermutation"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/extensions/epe/pkg/wiring"
	"github.com/openkruise/agentio/pkg/diagnosis"
)

type simulationRequest struct {
	SandboxUID   string            `json:"sandboxUID,omitempty"`
	InspectionID string            `json:"inspectionID"`
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Destination  string            `json:"destination,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

func (s simulationRequest) httpRequest(ctx context.Context) (httpreq.HTTPRequest, error) {
	u, err := url.ParseRequestURI(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		strings.Contains(s.URL, "#") {
		return httpreq.HTTPRequest{}, fmt.Errorf("expected an absolute HTTP(S) URL without userinfo or fragment")
	}
	if !httpguts.ValidHeaderFieldName(s.Method) || strings.EqualFold(s.Method, "CONNECT") {
		return httpreq.HTTPRequest{}, fmt.Errorf("expected an HTTP method for a post-TLS HTTP request")
	}
	values := map[string]string{":method": s.Method, ":authority": u.Host, ":scheme": u.Scheme, ":path": u.RequestURI()}
	for name, value := range s.Headers {
		key := strings.ToLower(name)
		if !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) {
			return httpreq.HTTPRequest{}, fmt.Errorf("invalid HTTP header")
		}
		if _, ok := values[key]; ok {
			return httpreq.HTTPRequest{}, fmt.Errorf("duplicate header %q", key)
		}
		values[key] = value
	}
	headers := new(core.HeaderMap)
	for key, value := range values {
		headers.Headers = append(headers.Headers, &core.HeaderValue{Key: key, RawValue: []byte(value)})
	}
	_, request := attributes.Extract(ctx, &extproc.HttpHeaders{Headers: headers}, nil)
	if s.Destination != "" {
		addr, err := netip.ParseAddrPort(s.Destination)
		if err != nil || addr.Port() == 0 {
			return request, fmt.Errorf("destination must be an IP:port")
		}
		request.OriginalDestination, request.Port = addr, int32(addr.Port())
	}
	return request, nil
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

var inspectionFilters = sync.OnceValues(wiring.BuildValidationFilters)

// Compile once when the admin opens a publication. The resulting rules are read-only.
func (p *inspection) prepareMatchers(raw []*security.SecurityProfile) error {
	if p.report.State != "published" {
		return nil
	}
	regs, err := inspectionFilters()
	if err != nil {
		return err
	}
	p.filters = regs
	p.profiles = make([]*securityprofile.Profile, len(raw))
	p.issues = make([]string, len(raw))
	for i, ref := range p.report.Policies {
		if ref.Kind != "Sandbox" && !strings.HasSuffix(ref.Kind, "SecurityProfile") {
			continue
		}
		if !ref.Available {
			p.issues[i] = "missingReference"
		} else {
			uid := ""
			if ref.Kind == "Sandbox" {
				uid = ref.SandboxUID
				if uid == "" {
					uid = p.report.UID
				}
			}
			profile, err := securityprofile.FromXDS(raw[i], uid, regs)
			if err == nil {
				p.profiles[i] = profile
				continue
			}
			p.issues[i] = "invalidPublishedProfile"
		}
	}
	return nil
}

type inspection struct {
	report   sandboxReport
	profiles []*securityprofile.Profile
	filters  []filter.Registration
	issues   []string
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
		if issue := p.issues[i]; issue != "" {
			trace.Outcome = issue
			trace.Steps = append(trace.Steps, traceStep{Policy: i, Outcome: issue})
			return trace
		}
		if profile != nil {
			trace.Outcome = "destinationAuthorization"
		}
	}
	return trace
}

// Simulate against the pinned publication without running filters or calling providers.
func (p *inspection) simulate(req httpreq.HTTPRequest, sandboxUID string) httpTrace {
	trace := p.initialTrace(sandboxUID)
	if trace.Outcome != "destinationAuthorization" {
		return trace
	}
	for i, profile := range p.profiles {
		if scope := p.report.Policies[i].SandboxUID; profile == nil || (scope != "" && scope != sandboxUID) {
			continue
		}
		for j, rule := range profile.Rules {
			step := traceStep{Policy: i, Rule: rule.Name, Outcome: "notMatched"}
			match := rule.MatchingIndex(&req)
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
				trace.projectRule(&step, profile.Projections[j], p.filters, rule)
			}
			trace.Steps = append(trace.Steps, step)
		}
		if len(profile.TCPPolicy.GetRules()) > 0 {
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

func (t *httpTrace) projectRule(
	step *traceStep,
	projection securityprofile.RuleProjection,
	regs []filter.Registration,
	rule securityprofile.Rule,
) {
	step.Outcome = "matched"
	for j, cfg := range projection.Cfgs {
		if cfg == nil {
			continue
		}
		name := regs[j].Name
		step.Actions = append(step.Actions, name)
		switch name {
		case bypass.FilterName:
			step.Outcome = "bypass"
		case block.FilterName:
			step.Outcome = "blocked"
			t.Status = cfg.(block.Config).ReplyStatus()
		case headermutation.FilterName:
			dynamic := false
			for _, h := range rule.Actions.HeaderManipulation.Set {
				if strings.Contains(h.Value, "{{") || strings.Contains(h.Value, "<no value>") ||
					!httpguts.ValidHeaderFieldValue(h.Value) {
					dynamic = true
					break
				}
			}
			if !dynamic {
				continue
			}
			step.Outcome = "runtime"
		default:
			step.Outcome = "runtime"
		}
		t.Outcome = step.Outcome
		return
	}
}
