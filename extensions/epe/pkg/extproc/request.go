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
package extproc

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"

	extProcV3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/go-logr/logr"
	"github.com/google/uuid"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	structpb "google.golang.org/protobuf/types/known/structpb"
	log "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc/attributes"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/logging"
)

const (
	// headerRequestID is Envoy's standard per-request correlation header.
	// Its value is attached to every log line in the ext-proc request path
	// (empty string when the header is absent).
	headerRequestID = "x-request-id"
	// logKeyRequestID is the structured-log key carrying the request ID.
	logKeyRequestID = "requestID"
	// requestBodyMode must stay BUFFERED: STREAMED releases acknowledged chunks
	// upstream before the verdict and prevents body-phase header mutations.
	requestBodyMode = extProcV3.ProcessingMode_BUFFERED
	// responseBodyMode has the same constraint in the response direction.
	responseBodyMode = extProcV3.ProcessingMode_BUFFERED
)

// HandleRequestHeaders decodes the gateway context, runs the request pipeline
// and translates its decision into ext_proc responses and stream obligations.
func (s *Server) HandleRequestHeaders(
	ctx context.Context,
	headers *extProcPb.HttpHeaders,
	attrs map[string]*structpb.Struct,
	state *streamState,
) ([]*extProcPb.ProcessingResponse, error) {
	// Tag every log line in this request's ext-proc path with the request
	// ID, and propagate it through ctx so downstream filters inherit it.
	requestID := extractRequestID(headers)
	logger := log.FromContext(ctx).WithValues(logKeyRequestID, requestID)
	ctx = log.IntoContext(ctx, logger)
	loggerD := logger.V(logging.DEBUG)
	// The log lines on this path are guarded rather than left to the level
	// check inside Info: Go builds the key-value slice at the call site, so an
	// unguarded line costs an allocation on every request even with the level
	// off.
	if loggerD.Enabled() {
		// Attribute values can carry credentials (filter_state tokens);
		// log only the key names.
		loggerD.Info("handling request headers", "req.AttributeKeys", slices.Sorted(maps.Keys(attrs)))
	}

	st := state.stream
	st.RequestID = requestID
	st.Info.RequestID = requestID
	if st.Info.RequestID == "" {
		st.Info.RequestID = uuid.NewString()
	}
	state.markRequestSeen()

	caller, req := attributes.Extract(ctx, headers, attrs)
	st.Caller = caller
	st.Request = req
	target, err := attributes.ExtractUpstream(attrs)
	if err != nil {
		return invalidRouteUpstreamDeny, nil
	}
	st.Upstream = target

	if !caller.Subject.HasIdentity() {
		// Static destination authorization does not require a workload identity.
		// Authorizers enforce their own identity requirements unless the caller
		// explicitly requires identity at the request boundary.
		logger.V(logging.DEFAULT).Info("subject identity missing from filter_state",
			"workload", caller.Subject.Workload.String(), "sandbox", caller.Subject.Sandbox.String(),
			"failClosed", s.failClosedOnMissingIdentity)
		if s.failClosedOnMissingIdentity {
			return missingIdentityDeny, nil
		}
	}

	var opts []engine.RequestOption
	if headers.GetEndOfStream() {
		opts = append(opts, engine.WithAvailableRequestBody(filter.Body{Complete: true}))
	}
	result, err := s.pipeline.ProcessHeaders(ctx, st, opts...)
	if result == nil {
		return nil, err
	}
	return requestHeadersResponse(state, result, loggerD), err
}

// requestHeadersResponse records only the obligations created by the wire response.
func requestHeadersResponse(
	state *streamState,
	reqHeadersRes *engine.RequestHeadersResult,
	loggerD logr.Logger,
) []*extProcPb.ProcessingResponse {
	state.upstreamMutation = !reqHeadersRes.AuthorizationPin && reqHeadersRes.Route.HasTarget()
	state.responseScope = reqHeadersRes.ResponseScope
	responses := translateRequestHeadersResult(reqHeadersRes, loggerD, state.stream.Caller)
	if len(responses) == 1 && responses[0].GetImmediateResponse() != nil {
		reqHeadersRes.Disposition = engine.DispositionBlocked
	}

	// ModeOverride must restate both body modes because Envoy copies them
	// unconditionally. A blocked result must not carry an override.
	if reqHeadersRes.Disposition != engine.DispositionBlocked {
		wantResponse := reqHeadersRes.Subscriptions&filter.PhaseResponseHeaders != 0
		wantBody := reqHeadersRes.NeedsBody()
		if wantBody || wantResponse {
			override := &extProcV3.ProcessingMode{
				RequestBodyMode:  extProcV3.ProcessingMode_NONE,
				ResponseBodyMode: extProcV3.ProcessingMode_NONE,
			}
			if wantBody {
				override.RequestBodyMode = requestBodyMode
			}
			if wantResponse {
				override.ResponseHeaderMode = extProcV3.ProcessingMode_SEND
			}
			resp := cloneResponse(responses[0])
			resp.ModeOverride = override
			responses = append([]*extProcPb.ProcessingResponse{resp}, responses[1:]...)
		}
		if wantBody {
			state.requestBodyContinuation = reqHeadersRes
		}
		if wantResponse {
			state.awaitResponseHeaders = true
		}
	}

	// Finalization for terminal dispositions lives in armFinalization; the
	// no-op it performs for a passthrough or mutated result leaves teardown to
	// stream end, mirroring the body phase.
	state.armFinalization(reqHeadersRes.Disposition)
	return responses
}

// HandleResponseHeaders records the upstream status into the stream and
// dispatches the response-headers phase.
func (s *Server) HandleResponseHeaders(
	ctx context.Context,
	headers *extProcPb.HttpHeaders,
	state *streamState,
) ([]*extProcPb.ProcessingResponse, error) {
	if state == nil || state.lifecycle == lifecycleIdle {
		return nil, status.Error(codes.FailedPrecondition,
			"received response headers before request headers")
	}
	if headers == nil || headers.GetHeaders() == nil {
		return nil, status.Error(codes.InvalidArgument, "response headers are missing")
	}

	if state.lifecycle == lifecycleFinalized {
		// A static response-header mode can outlive a terminal request decision.
		// Acknowledge the first valid message without reopening filter dispatch or audit.
		state.awaitResponseHeaders = false
		return emptyResponseHeadersAck, nil
	}

	respHeaders := attributes.ExtractHeaders(headers)
	responseStatus, err := strconv.Atoi(respHeaders.Last(":status"))
	if err != nil {
		responseStatus = 0
	}
	state.stream.Response = httpreq.HTTPResponse{
		Status:  responseStatus,
		Headers: respHeaders,
	}
	// End-of-stream response headers are the complete bodyless response. Satisfy
	// any NeedBody action inline because no response-body message will follow.
	var evalOpts []engine.ResponseOption
	isConnect := strings.EqualFold(state.stream.Request.Method, "CONNECT")
	if headers.GetEndOfStream() && !isConnect {
		evalOpts = append(evalOpts, engine.WithAvailableResponseBody(filter.Body{Complete: true}))
	}
	// Dispatch only to subscribed pairs within the request walk's response scope.
	respHeadersRes, evalErr := s.pipeline.Rules.EvalResponseHeaders(
		ctx,
		state.stream,
		state.stream.Policies.FilterRules,
		state.responseScope,
		evalOpts...)
	if evalErr != nil {
		// Contract and protocol errors return no acknowledgement.
		return nil, evalErr
	}
	// A successful CONNECT turns subsequent response DATA into tunnel payload,
	// not an HTTP response body. Refuse body-dependent response processing at
	// the headers boundary instead of arming BUFFERED mode. The same rule is
	// applied to non-2xx CONNECT responses so policy behavior does not depend on
	// whether Envoy happened to mark a bodyless response end-of-stream.
	if isConnect && respHeadersRes.NeedsBody() {
		respHeadersRes.Disposition = engine.DispositionBlocked
		respHeadersRes.Reply = connectResponseBodyUnsupportedReply
	}
	state.awaitResponseHeaders = false
	responses := translateResponseHeadersResult(respHeadersRes)
	if respHeadersRes.Disposition != engine.DispositionBlocked && respHeadersRes.NeedsBody() {
		// DEFAULT restores Envoy's configured SKIP, which suppresses content-length mutations.
		override := &extProcV3.ProcessingMode{
			RequestBodyMode:    extProcV3.ProcessingMode_NONE,
			ResponseHeaderMode: extProcV3.ProcessingMode_SEND,
			ResponseBodyMode:   responseBodyMode,
		}
		resp := cloneResponse(responses[0])
		resp.ModeOverride = override
		responses = append([]*extProcPb.ProcessingResponse{resp}, responses[1:]...)
		state.responseBodyContinuation = respHeadersRes
		return responses, nil
	}
	state.lifecycle = lifecycleFinalizePending
	return responses, nil
}

// cloneResponse copies a ProcessingResponse so ModeOverride can be set
// without mutating package-level singletons (e.g. defaultPassThrough).
// proto.Clone is used because proto messages embed internal state that must
// not be copied by assignment.
func cloneResponse(r *extProcPb.ProcessingResponse) *extProcPb.ProcessingResponse {
	return proto.Clone(r).(*extProcPb.ProcessingResponse)
}

// extractRequestID returns the x-request-id header value, or "" when the
// header is absent. Envoy normalizes header names to lowercase, but the
// comparison is case-insensitive to stay robust against non-Envoy callers
// (e.g. unit tests).
func extractRequestID(headers *extProcPb.HttpHeaders) string {
	if headers == nil || headers.GetHeaders() == nil {
		return ""
	}
	for _, h := range headers.GetHeaders().GetHeaders() {
		if strings.EqualFold(h.Key, headerRequestID) {
			return attributes.HeaderValue(h)
		}
	}
	return ""
}

// HandleRequestTrailers returns an empty pass-through response.
func (s *Server) HandleRequestTrailers(
	ctx context.Context,
	trailers *extProcPb.HttpTrailers,
) ([]*extProcPb.ProcessingResponse, error) {
	return emptyRequestTrailersAck, nil
}

// HandleResponseTrailers returns an empty pass-through response.
func (s *Server) HandleResponseTrailers(
	ctx context.Context,
	trailers *extProcPb.HttpTrailers,
) ([]*extProcPb.ProcessingResponse, error) {
	return emptyResponseTrailersAck, nil
}
