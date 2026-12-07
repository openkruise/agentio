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
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"golang.org/x/net/http/httpguts"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// processingAction accepts the acknowledgement for the event being handled, or an immediate response.
func processingAction(event *ext.ProcessingRequest, reply *ext.ProcessingResponse) (filter.Action, error) {
	if reply == nil {
		return filter.Action{}, fmt.Errorf("missing callout response")
	}
	if reply.ModeOverride != nil || reply.OverrideMessageTimeout != nil || reply.DynamicMetadata != nil ||
		len(reply.TypedDynamicMetadata) != 0 || reply.RequestDrain || reply.RequestDrainRequests ||
		reply.RequestDrainResponses || reply.ServerWindowUpdate != nil {
		return filter.Action{}, fmt.Errorf("unsupported callout response control")
	}
	if stop := reply.GetImmediateResponse(); stop != nil {
		return immediateAction(stop)
	}
	switch {
	case event.GetRequestHeaders() != nil && reply.GetRequestHeaders() != nil:
		return headersAction(reply.GetRequestHeaders().Response, false)
	case event.GetResponseHeaders() != nil && reply.GetResponseHeaders() != nil:
		return headersAction(reply.GetResponseHeaders().Response, true)
	case event.GetRequestBody() != nil && reply.GetRequestBody() != nil:
		return bodyAction(reply.GetRequestBody().Response)
	case event.GetResponseBody() != nil && reply.GetResponseBody() != nil:
		return bodyAction(reply.GetResponseBody().Response)
	default:
		return filter.Action{}, fmt.Errorf("callout response %T does not match event %T", reply.Response, event.Request)
	}
}

func hasCommonControl(common *ext.CommonResponse) bool {
	return common.GetStatus() != ext.CommonResponse_CONTINUE || common.GetTrailers() != nil ||
		common.GetClearRouteCache()
}

func headersAction(common *ext.CommonResponse, allowStatus bool) (filter.Action, error) {
	if hasCommonControl(common) || common.GetBodyMutation() != nil {
		return filter.Action{}, fmt.Errorf("unsupported mutation or control in callout headers response")
	}
	m, err := headerMutation(common.GetHeaderMutation(), allowStatus)
	if err != nil {
		return filter.Action{}, err
	}
	if len(m.HeaderOps) == 0 && m.StatusCode == nil {
		return filter.Continue(), nil
	}
	return filter.Continue(m), nil
}

func bodyAction(common *ext.CommonResponse) (filter.Action, error) {
	if hasCommonControl(common) || common.GetHeaderMutation() != nil {
		return filter.Action{}, fmt.Errorf("unsupported mutation or control in callout body response")
	}
	body := common.GetBodyMutation()
	if body == nil {
		return filter.Continue(), nil
	}
	switch b := body.Mutation.(type) {
	case *ext.BodyMutation_Body:
		data := b.Body
		if data == nil {
			data = []byte{}
		}
		return filter.Continue(filter.Mutation{Body: data}), nil
	case *ext.BodyMutation_ClearBody:
		if !b.ClearBody {
			return filter.Continue(), nil
		}
		return filter.Continue(filter.Mutation{Body: []byte{}}), nil
	default:
		return filter.Action{}, fmt.Errorf("unsupported callout body mutation")
	}
}

func immediateAction(reply *ext.ImmediateResponse) (filter.Action, error) {
	code := int(reply.GetStatus().GetCode())
	if code < 200 || code > 599 {
		return filter.Action{}, fmt.Errorf("callout reply status %d is outside 200..599", code)
	}
	if reply.GrpcStatus != nil {
		return filter.Action{}, fmt.Errorf("callout immediate response does not support gRPC status")
	}
	if len(reply.GetHeaders().GetRemoveHeaders()) != 0 {
		return filter.Action{}, fmt.Errorf("cannot remove headers from an immediate response")
	}
	if len(reply.Details) > 256 || !utf8.ValidString(reply.Details) ||
		strings.ContainsFunc(reply.Details, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return filter.Action{}, fmt.Errorf("invalid callout immediate response details")
	}
	mutation, err := headerMutation(reply.Headers, false)
	if err != nil {
		return filter.Action{}, err
	}
	return filter.Stop(
		filter.Reply{Status: code, Body: reply.Body, HeaderOps: mutation.HeaderOps, Details: reply.Details},
	), nil
}

// ext_proc applies removals before the ordered set_headers list.
func headerMutation(h *ext.HeaderMutation, allowStatus bool) (filter.Mutation, error) {
	var m filter.Mutation
	for _, k := range h.GetRemoveHeaders() {
		name, err := filter.ValidateHeaderName(filter.HeaderRemove, k)
		if err != nil {
			return m, err
		}
		m.HeaderOps = append(m.HeaderOps, filter.HeaderOp{Kind: filter.HeaderRemove, Name: name})
	}
	for _, o := range h.GetSetHeaders() {
		header := o.GetHeader()
		if header == nil || header.Value != "" || o.KeepEmptyValue {
			return m, fmt.Errorf("set_headers requires a header with raw_value")
		}
		kind, err := setHeaderKind(o)
		if err != nil {
			return m, err
		}
		value := string(header.RawValue)
		if !httpguts.ValidHeaderFieldValue(value) {
			return m, fmt.Errorf("invalid callout header value")
		}
		if header.Key == ":status" && allowStatus && kind == filter.HeaderSet {
			code, err := strconv.Atoi(value)
			if err != nil || len(value) != 3 || code < 200 || code > 599 {
				return m, fmt.Errorf("invalid callout response :status")
			}
			m.StatusCode = &code
			continue
		}
		name, err := filter.ValidateHeaderName(kind, header.Key)
		if err != nil {
			return m, err
		}
		m.HeaderOps = append(m.HeaderOps, filter.HeaderOp{Kind: kind, Name: name, Value: value})
	}
	return m, nil
}

func setHeaderKind(o *core.HeaderValueOption) (filter.HeaderOpKind, error) {
	// Envoy ext_proc uses the append wrapper and defaults to overwrite.
	appendValue := o.GetAppend().GetValue() //nolint:staticcheck // ext_proc uses this protobuf field.
	switch o.AppendAction {
	case core.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD:
		if appendValue {
			return filter.HeaderAdd, nil
		}
	case core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD:
		if appendValue {
			return 0, fmt.Errorf("conflicting callout header append options")
		}
	default:
		return 0, fmt.Errorf("unsupported callout header append action %s", o.AppendAction)
	}
	return filter.HeaderSet, nil
}
