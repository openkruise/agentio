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
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// decisionAction validates the webhook reply for this phase and translates it
// into an engine action.
func decisionAction(phase Phase, d Decision) (filter.Action, error) {
	if err := d.Validate(phase); err != nil {
		return filter.Action{}, err
	}
	if d.Action == ActionRespond {
		return respondAction(d), nil
	}
	mutations := phaseMutations(phase, d)
	if d.Action == ActionBypass {
		return filter.Bypass(mutations...), nil
	}
	return filter.Continue(mutations...), nil
}

// respondAction builds the terminal reply. filter.Stop takes no mutations by
// design: the message the callout rejected never goes anywhere, so mutating it
// would be meaningless.
func respondAction(d Decision) filter.Action {
	reply := filter.Reply{
		Status:    *d.Response.StatusCode,
		HeaderOps: headerOps(d.Response.Headers),
		// Reason is the only audit channel a respond decision has; Details is
		// where the engine can carry it (RESPONSE_CODE_DETAILS). Validate has
		// already bounded it to what Envoy tolerates on that path.
		Details: d.Reason,
	}
	if d.Response.Body != nil {
		reply.Body = []byte(*d.Response.Body)
	}
	return filter.Stop(reply)
}

// phaseMutations extracts the changes shared by continue and bypass.
func phaseMutations(phase Phase, d Decision) []filter.Mutation {
	var (
		headers []HeaderMutation
		body    *Body
		status  *int
	)
	if phase == PhaseRequest {
		if d.Request != nil {
			headers, body = d.Request.Headers, d.Request.Body
		}
	} else if d.Response != nil {
		headers, body, status = d.Response.Headers, d.Response.Body, d.Response.StatusCode
	}

	if len(headers) == 0 && body == nil && status == nil {
		return nil
	}

	mutation := filter.Mutation{HeaderOps: headerOps(headers), StatusCode: status}
	// nil leaves the body alone; non-nil, including empty, replaces it — the
	// same contract filter.Mutation.Body documents.
	if body != nil {
		mutation.Body = []byte(*body)
	}
	return []filter.Mutation{mutation}
}

// headerOps converts validated header mutations into engine ops in order.
func headerOps(mutations []HeaderMutation) []filter.HeaderOp {
	if len(mutations) == 0 {
		return nil
	}
	ops := make([]filter.HeaderOp, 0, len(mutations))
	for _, mutation := range mutations {
		op := filter.HeaderOp{
			Kind: opKinds[mutation.Operation],
			Name: strings.ToLower(mutation.Name),
		}
		if mutation.Value != nil {
			op.Value = *mutation.Value
		}
		ops = append(ops, op)
	}
	return ops
}
