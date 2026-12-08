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
	payload, err := collectedBody(cfg, phase, body, "request")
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
			Body:      payload,
		},
	}, nil
}

// buildResponseInvocation renders the upstream response and original caller context.
func buildResponseInvocation(cfg Config, st *filter.Stream, body filter.Body) (Invocation, error) {
	phase := *cfg.Response
	payload, err := collectedBody(cfg, phase, body, "response")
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
			Body:       payload,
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

// collectedBody validates the full body before EPE discloses it to the webhook.
func collectedBody(cfg Config, phase PhaseConfig, body filter.Body, direction string) (*Body, error) {
	if !phase.Body {
		return nil, nil
	}
	if !body.Complete {
		return nil, fmt.Errorf("callout %s body is incomplete", direction)
	}
	limit := phase.MaxBodyBytes
	if limit == 0 {
		limit = cfg.MaxBodyBytes
	}
	if int64(len(body.Bytes)) > limit {
		return nil, fmt.Errorf("callout %s body is %d bytes, over the %d byte limit", direction, len(body.Bytes), limit)
	}
	payload := Body(body.Bytes)
	if payload == nil {
		payload = Body{}
	}
	return &payload, nil
}
