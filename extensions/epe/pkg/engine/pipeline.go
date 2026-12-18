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

package engine

import (
	"context"
	"errors"
	"net/http"
	"strings"

	log "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/logging"
)

// ConnectRequestBodyUnsupportedDetails identifies a request for tunnel payload inspection.
const ConnectRequestBodyUnsupportedDetails = "epe_connect_request_body_unsupported"

// RequestPipeline orchestrates the request phases around the ordered rule engine.
// It is shared across streams. All request state lives on the stream and its results.
type RequestPipeline struct {
	ResolveContext filter.ContextResolver
	ResolvePolicy  Resolver
	Rules          *Engine
	Authorize      RequestAuthorizer
}

// ProcessHeaders binds the request, evaluates rules and finalizes forwarding
// before any body callback. A policy lookup error carries a local reply as well
// as the cause so the adapter can deny the request and report the failed lookup.
func (p *RequestPipeline) ProcessHeaders(
	ctx context.Context,
	st *filter.Stream,
	opts ...RequestOption,
) (*RequestHeadersResult, error) {
	ctx, cancel := p.Rules.withBudget(ctx)
	defer cancel()

	if err := p.bind(ctx, st); err != nil {
		return blockedHeaders(
			filter.Reply{Status: http.StatusServiceUnavailable, Details: "epe_policy_unavailable"},
		), err
	}
	units := st.Policies.FilterRules
	if len(units) == 0 && p.Authorize == nil {
		return &RequestHeadersResult{Disposition: DispositionPassthrough}, nil
	}
	subscriptions, err := p.Rules.ValidateSubscriptions(units)
	if err != nil {
		return nil, err
	}
	result, err := p.Rules.evalRequestHeaders(ctx, st, units)
	if err != nil {
		if authErr, ok := errors.AsType[*RequestAuthorizationError](err); ok {
			return blockedHeaders(*authorizationFailure(ctx, st, authErr.Err)), nil
		}
		return nil, err
	}
	if result.Disposition == DispositionBlocked {
		return result, nil
	}
	// CONNECT payload belongs to the tunnel. An empty inline body would
	// incorrectly satisfy a filter that requires payload inspection.
	if result.NeedsBody() && strings.EqualFold(st.Request.Method, http.MethodConnect) {
		return blockedHeaders(filter.Reply{
			Status:  http.StatusInternalServerError,
			Details: ConnectRequestBodyUnsupportedDetails,
		}), nil
	}
	// A bypass ends the rule walk. Empty and bypassed walks still reach here.
	if p.Authorize != nil {
		if reply := p.finalizeForwarding(ctx, st, result); reply != nil {
			return blockedHeaders(*reply), nil
		}
	}
	result.Subscriptions = subscriptions
	completed, err := p.Rules.completeRequestHeaders(ctx, st, result, opts)
	if err != nil {
		// A failed inline callback can leave pending mutations in the engine
		// result. Only a policy lookup failure carries a reply with its error.
		return nil, err
	}
	return completed, nil
}

// ProcessBody resumes registered callbacks with the complete buffered request.
// It reuses the policy snapshot, filter instances and authorized target.
func (p *RequestPipeline) ProcessBody(
	ctx context.Context,
	st *filter.Stream,
	prior *RequestHeadersResult,
	data []byte,
) (*RequestBodyResult, error) {
	return p.Rules.EvalRequestBody(ctx, st, prior, filter.Body{Bytes: data, Complete: true})
}

func blockedHeaders(reply filter.Reply) *RequestHeadersResult {
	return &RequestHeadersResult{Disposition: DispositionBlocked, Reply: reply}
}

func (p *RequestPipeline) bind(ctx context.Context, st *filter.Stream) error {
	if st.Caller.Subject.Workload.HasIdentity() && p.ResolveContext != nil {
		resolved, err := p.ResolveContext(ctx, st.RequestContext)
		if err != nil {
			return err
		}
		st.RequestContext = resolved
	}
	subject := st.Caller.Subject
	if !subject.HasIdentity() {
		return nil
	}
	req := st.Request
	res, err := p.ResolvePolicy(ctx, subject, &req)
	// A failed binding can still identify matching rules for the stream audit.
	if res.StreamLogger != nil {
		st.Policies.StreamLogger = res.StreamLogger
	}
	if err != nil {
		return err
	}
	st.Policies.FilterRules = res.Units
	st.Policies.DestinationAuthorizer = res.DestinationAuthorizer
	if logger := log.FromContext(ctx).V(logging.DEBUG); logger.Enabled() {
		logger.Info("handling request",
			"workload", subject.Workload.String(), "sandbox", subject.Sandbox.String(),
			"method", req.Method, "host", req.Host, "port", req.Port, "path", req.Path,
			"units", len(res.Units))
	}
	return nil
}
