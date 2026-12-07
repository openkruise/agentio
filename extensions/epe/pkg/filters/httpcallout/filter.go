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
	"context"
	"fmt"
	"strings"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// Filter delivers events for one matched rule.
type Filter struct {
	filter.PassThrough
	cfg    Config
	client Client
	unit   filter.UnitID
}

// NewDescriptor declares httpcallout to the framework. Every phase is declared
// because one Config may enable either direction; which ones actually run is
// decided per config by SubscribesOf and the guards below.
func NewDescriptor(deps Deps) filter.Descriptor[Config] {
	return filter.Descriptor[Config]{
		Name: FilterName,
		Phases: filter.PhaseRequestHeaders | filter.PhaseRequestBody |
			filter.PhaseResponseHeaders | filter.PhaseResponseBody,
		// Inverted from tokentransform: a callout is a security control, so the
		// safe default is to deny when it cannot be consulted, and FailOpen is
		// the explicit opt-out.
		OnError: func(cfg Config) filter.FailurePolicy {
			if cfg.FailOpen {
				return filter.FailOpen
			}
			return filter.FailClosed
		},
		// Not optional: without it the response walk skips this pair entirely
		// and the response half never runs. Returning 0 for a request-only
		// config is equally load-bearing — it keeps those requests from paying
		// ResponseHeaderMode SEND for a phase that would do nothing.
		SubscribesOf: func(cfg Config) filter.Phase {
			if cfg.Response == nil {
				return 0
			}
			return filter.PhaseResponseHeaders
		},
		New: func(rule filter.RuleConfig[Config]) filter.Filter {
			return &Filter{cfg: rule.Cfg, client: deps.Client, unit: rule.ID}
		},
	}
}

// OnRequestHeaders sends the selected request headers and requests a buffered body when configured.
func (f *Filter) OnRequestHeaders(ctx context.Context, st *filter.Stream) (filter.Action, error) {
	cfg := f.cfg.Request
	if cfg == nil {
		return filter.Continue(), nil
	}
	// The adapter rejects CONNECT when a policy needs the tunnel's body.
	if cfg.Body && strings.EqualFold(st.Request.Method, "CONNECT") {
		return filter.NeedBody(), nil
	}
	headers := requestHeaders(st.Request, cfg.Headers)
	event := &ext.ProcessingRequest{Request: &ext.ProcessingRequest_RequestHeaders{RequestHeaders: headers}}
	return f.onHeaders(ctx, st, event, cfg.Body && !headers.EndOfStream)
}

// OnResponseHeaders sends the selected response headers and requests a buffered body when configured.
func (f *Filter) OnResponseHeaders(ctx context.Context, st *filter.Stream) (filter.Action, error) {
	cfg := f.cfg.Response
	if cfg == nil {
		return filter.Continue(), nil
	}
	if cfg.Body && strings.EqualFold(st.Request.Method, "CONNECT") {
		return filter.NeedBody(), nil
	}
	headers := responseHeaders(st.Response, cfg.Headers)
	event := &ext.ProcessingRequest{Request: &ext.ProcessingRequest_ResponseHeaders{ResponseHeaders: headers}}
	return f.onHeaders(ctx, st, event, cfg.Body && !headers.EndOfStream)
}

func (f *Filter) onHeaders(
	ctx context.Context,
	st *filter.Stream,
	req *ext.ProcessingRequest,
	needBody bool,
) (filter.Action, error) {
	act, err := f.call(ctx, st, req)
	if err == nil && needBody && act.Kind() == filter.KindContinue {
		return filter.NeedBody(act.Mutations()...), nil
	}
	return act, err
}

// OnRequestBody sends the complete request body.
func (f *Filter) OnRequestBody(ctx context.Context, st *filter.Stream, body filter.Body) (filter.Action, error) {
	return f.onBody(ctx, st, f.cfg.Request, body, true)
}

// OnResponseBody sends the complete upstream response body.
func (f *Filter) OnResponseBody(ctx context.Context, st *filter.Stream, body filter.Body) (filter.Action, error) {
	return f.onBody(ctx, st, f.cfg.Response, body, false)
}

func (f *Filter) onBody(
	ctx context.Context,
	st *filter.Stream,
	phase *PhaseConfig,
	body filter.Body,
	request bool,
) (filter.Action, error) {
	if phase == nil || !phase.Body {
		return filter.Continue(), nil
	}
	limit := phase.MaxBodyBytes
	if limit == 0 {
		limit = f.cfg.MaxBodyBytes
	}
	if !body.Complete || int64(len(body.Bytes)) > limit {
		return filter.Action{}, fmt.Errorf("callout requires a complete body within %d bytes", limit)
	}
	data := &ext.HttpBody{Body: body.Bytes, EndOfStream: body.EndOfStream}
	event := &ext.ProcessingRequest{}
	if request {
		event.Request = &ext.ProcessingRequest_RequestBody{RequestBody: data}
	} else {
		event.Request = &ext.ProcessingRequest_ResponseBody{ResponseBody: data}
	}
	return f.call(ctx, st, event)
}

func (f *Filter) call(ctx context.Context, st *filter.Stream, event *ext.ProcessingRequest) (filter.Action, error) {
	if f.client == nil {
		return filter.Action{}, fmt.Errorf("callout client is not configured")
	}
	metadata, err := callerMetadata(st.Caller.Subject)
	if err != nil {
		return filter.Action{}, fmt.Errorf("build callout metadata: %w", err)
	}
	event.MetadataContext = metadata
	response, err := f.client.Call(ctx, f.cfg.Provider, st.Info.CalloutID(f.unit), event)
	if err != nil {
		return filter.Action{}, err
	}
	return processingAction(event, response)
}
