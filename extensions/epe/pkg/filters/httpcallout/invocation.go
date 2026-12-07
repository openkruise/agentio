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
package httpcallout

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

// buildRequestInvocation renders the enabled request phase.
func buildRequestInvocation(cfg Config, st *filter.Stream, body filter.Body) (Invocation, error) {
	phase := *cfg.Request
	text, err := bodyText(cfg, phase, body, "request")
	if err != nil {
		return Invocation{}, err
	}
	caller, source := callerContexts(st.Caller.Subject)
	return Invocation{
		Version: ProtocolVersion,
		Phase:   PhaseRequest,
		Subject: caller,
		Source:  source,
		Request: &HTTPRequest{
			Method:    st.Request.Method,
			Scheme:    st.Request.Scheme,
			Authority: cmp.Or(st.Request.Headers[":authority"], st.Request.Headers["host"]),
			Path:      st.Request.Headers[":path"],
			Headers:   forwardedHeaders(phase.Headers, st.Request.Headers, st.Request.EarlierHeaderValues),
			Body:      text,
		},
	}, nil
}

// buildResponseInvocation renders the upstream response and original caller context.
func buildResponseInvocation(cfg Config, st *filter.Stream, body filter.Body) (Invocation, error) {
	phase := *cfg.Response
	text, err := bodyText(cfg, phase, body, "response")
	if err != nil {
		return Invocation{}, err
	}
	caller, source := callerContexts(st.Caller.Subject)
	return Invocation{
		Version: ProtocolVersion,
		Phase:   PhaseResponse,
		Subject: caller,
		Source:  source,
		Response: &HTTPResponse{
			StatusCode: st.Response.Status,
			Headers:    forwardedHeaders(phase.Headers, st.Response.Headers, st.Response.EarlierHeaderValues),
			Body:       text,
		},
	}, nil
}

func callerContexts(s subject.Subject) (SubjectContext, SourceContext) {
	var caller SubjectContext
	workload := s.Workload
	if workload.Namespace != "" || workload.Name != "" || len(workload.Labels) > 0 {
		caller.Workload = &WorkloadContext{
			Namespace: workload.Namespace,
			Name:      workload.Name,
			Labels:    workload.Labels,
		}
	}
	if s.Sandbox != nil && s.Sandbox.UID != "" {
		caller.Sandbox = &SandboxContext{UID: s.Sandbox.UID}
	}
	return caller, SourceContext{Address: workload.IP}
}

// forwardedHeaders returns an owned map of the ordinary headers selected for this phase.
func forwardedHeaders(cfg HeadersConfig, headers map[string]string, earlier map[string][]string) map[string][]string {
	switch cfg.Mode {
	case HeaderModeAllowlist:
		out := make(map[string][]string, len(cfg.Allowlist))
		for _, name := range cfg.Allowlist {
			if value, found := headers[name]; found {
				out[name] = slices.Concat(earlier[name], []string{value})
			}
		}
		return out
	case HeaderModeAll, HeaderModeDenylist:
		out := make(map[string][]string, len(headers))
		for name, value := range headers {
			if !strings.HasPrefix(name, ":") {
				out[name] = slices.Concat(earlier[name], []string{value})
			}
		}
		for _, name := range cfg.Denylist {
			delete(out, name)
		}
		return out
	default:
		// none, including an unset mode that never reached Effective.
		return nil
	}
}

// bodyText converts one direction's buffered body, or returns nil when the phase
// did not ask for one. nil and a pointer to "" are two different facts on the
// wire, so a phase that collects nothing must send nothing rather than an empty
// string a scanner would read as an empty message.
//
// An oversized body is a failure rather than a truncation: handing a scanner a
// prefix and treating its verdict as covering the whole body is a hole, not a
// degradation. The limit bounds what EPE sends, so it applies only when the body
// is actually collected.
//
// The UTF-8 contract is not checked here. Invocation.Validate is the one place
// that enforces it, and filter.callout runs it on every invocation before the
// round trip, so scanning here as well walked a 1 MiB body twice for one
// invariant. Validate has to keep the check regardless of what this function
// does: json.Marshal does not reject invalid UTF-8, it silently replaces each
// bad byte with U+FFFD, so dropping it there would send a scanner a mangled body
// and treat its verdict as covering the real one.
func bodyText(cfg Config, phase PhaseConfig, body filter.Body, direction string) (*string, error) {
	if !phase.Body {
		return nil, nil
	}
	limit := phase.MaxBodyBytes
	if limit == 0 {
		limit = cfg.MaxBodyBytes
	}
	if int64(len(body.Bytes)) > limit {
		return nil, fmt.Errorf("callout %s body is %d bytes, over the %d byte limit", direction, len(body.Bytes), limit)
	}
	text := string(body.Bytes)
	return &text, nil
}
