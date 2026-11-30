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
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/go-logr/logr"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// A capability is accepted only through authenticated gateway filter state.
// The native gateway advertises it before primary EPE processing; other consumers retain 503.
const proxyProtocolV1 = "agentio.proxy.v1"

func markProxyChecked(
	responses []*extproc.ProcessingResponse,
	st *filter.Stream,
	complete bool,
) []*extproc.ProcessingResponse {
	if !st.ProxyManaged || !complete || len(responses) != 1 || responses[0].GetImmediateResponse() != nil {
		return responses
	}
	out := cloneResponse(responses[0])
	if out.DynamicMetadata == nil {
		out.DynamicMetadata = &structpb.Struct{Fields: map[string]*structpb.Value{}}
	}
	if out.DynamicMetadata.Fields == nil {
		out.DynamicMetadata.Fields = map[string]*structpb.Value{}
	}
	metadata := metadataObject(out.DynamicMetadata, "agentio.proxy")
	if metadata == nil {
		return proxyDecisionDeny()
	}
	metadata.Fields["checked"] = structpb.NewBoolValue(true)
	return []*extproc.ProcessingResponse{out}
}

func proxyDecision(
	st *filter.Stream,
	route *filter.RouteMutation,
	ops []filter.HeaderOp,
) (upstreamproxy.Decision, error) {
	var d upstreamproxy.Decision
	if st == nil || route == nil || route.Proxy == nil {
		return d, fmt.Errorf("missing proxy context")
	}
	selection := route.Proxy
	if st.Caller.Subject.Workload.UID == "" {
		return d, fmt.Errorf("proxy workload identity is unavailable")
	}
	if selection.ProfileUID == "" || len(selection.PolicyVersion) != 64 {
		return d, fmt.Errorf("proxy policy identity is unavailable")
	}
	if !selection.Address.IsValid() || selection.Address.Port() == 0 || selection.Address.Addr().Zone() != "" {
		return d, fmt.Errorf("authorized proxy address is unavailable")
	}
	binding, err := proxyRequestBinding(st, ops)
	if err != nil {
		return d, err
	}
	return upstreamproxy.Decision{
		Protocol:      1,
		Binding:       binding,
		ProfileUID:    selection.ProfileUID,
		PolicyVersion: selection.PolicyVersion,
		Rule:          selection.RuleIndex,
		ProxyURL:      selection.URL,
		ProxyAddress:  selection.Address,
	}, nil
}

func proxyRequestBinding(st *filter.Stream, ops []filter.HeaderOp) (upstreamproxy.Binding, error) {
	var binding upstreamproxy.Binding
	request := filter.RequestAfterMutations(st.Request, ops)
	if request.Host != st.Request.Host || request.Port != st.Request.Port || request.Scheme != st.Request.Scheme ||
		request.Method != st.Request.Method {
		return binding, fmt.Errorf("proxy target changed during authorization")
	}
	if request.Port < 1 || request.Port > 65535 {
		return binding, fmt.Errorf("invalid proxy target port")
	}
	path := request.Path
	if request.RawQuery != "" {
		path += "?" + request.RawQuery
	} else if request.Headers[":path"] == path+"?" {
		// Preserve an explicitly empty query in the final wire binding.
		path += "?"
	}
	wireAuthority := request.Headers[":authority"]
	if wireAuthority == "" {
		wireAuthority = request.Headers["host"]
	}
	if wireAuthority == "" {
		wireAuthority = net.JoinHostPort(request.Host, strconv.Itoa(int(request.Port)))
	}
	// Pin the authorized destination port, never a ServiceEntry's override IP.
	authority, err := upstreamproxy.CanonicalAuthority(wireAuthority, request.Scheme, uint16(request.Port))
	if err != nil {
		return binding, err
	}
	u, err := url.Parse(request.Scheme + "://" + authority + path)
	if err != nil || !strings.HasPrefix(path, "/") || u.Host != authority || u.User != nil || u.Fragment != "" {
		return binding, fmt.Errorf("invalid proxy target URL")
	}
	return upstreamproxy.Binding{
		WorkloadUID: st.Caller.Subject.Workload.UID,
		Scheme:      request.Scheme,
		Authority:   authority,
		Method:      request.Method,
		Path:        path,
	}, nil
}

func withProxyDecision(
	responses []*extproc.ProcessingResponse,
	d upstreamproxy.Decision,
) []*extproc.ProcessingResponse {
	if len(responses) != 1 || responses[0].GetImmediateResponse() != nil {
		return responses
	}
	data, err := json.Marshal(d)
	if err != nil {
		return []*extproc.ProcessingResponse{
			immediateFromReply(filter.Reply{Status: 500, Details: "agentio_proxy_decision_invalid"}),
		}
	}
	out := cloneResponse(responses[0])
	if out.DynamicMetadata == nil {
		out.DynamicMetadata = &structpb.Struct{Fields: map[string]*structpb.Value{}}
	}
	if out.DynamicMetadata.Fields == nil {
		out.DynamicMetadata.Fields = map[string]*structpb.Value{}
	}
	out.DynamicMetadata.Fields["agentio.proxy"] = structpb.NewStructValue(
		&structpb.Struct{Fields: map[string]*structpb.Value{"decision": structpb.NewStringValue(string(data))}},
	)
	return []*extproc.ProcessingResponse{out}
}

func proxyDecisionDeny() []*extproc.ProcessingResponse {
	return []*extproc.ProcessingResponse{
		immediateFromReply(filter.Reply{Status: 503, Details: "agentio_proxy_decision_invalid"}),
	}
}

func translateProxyHeaders(
	st *filter.Stream,
	result *engine.RequestHeadersResult,
	logger logr.Logger,
) []*extproc.ProcessingResponse {
	if st.ProxyProtocol != proxyProtocolV1 || result.Disposition == engine.DispositionBlocked || result.NeedsBody() ||
		result.Route == nil ||
		result.Route.Proxy == nil {
		return translateRequestHeadersResult(result, logger, st.Caller)
	}
	d, err := proxyDecision(st, result.Route, result.HeaderOps)
	if err != nil {
		return proxyDecisionDeny()
	}
	copyResult := *result
	copyRoute := *result.Route
	copyRoute.Proxy = nil
	copyResult.Route = &copyRoute
	return withProxyDecision(translateRequestHeadersResult(&copyResult, logger, st.Caller), d)
}

func translateProxyBody(st *filter.Stream, result *engine.RequestBodyResult) []*extproc.ProcessingResponse {
	if st.ProxyProtocol != proxyProtocolV1 || result.Disposition == engine.DispositionBlocked || result.Route == nil ||
		result.Route.Proxy == nil {
		return translateRequestBodyResult(result)
	}
	d, err := proxyDecision(st, result.Route, result.HeaderOps)
	if err != nil {
		return proxyDecisionDeny()
	}
	copyResult := *result
	copyRoute := *result.Route
	copyRoute.Proxy = nil
	copyResult.Route = &copyRoute
	return withProxyDecision(translateRequestBodyResult(&copyResult), d)
}
