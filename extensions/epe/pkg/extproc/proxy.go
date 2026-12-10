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

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/go-logr/logr"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

const (
	proxyMetadataNamespace = "agentio.proxy"
	proxyDecisionField     = "decision"
)

func withProxyDecision(
	responses []*extproc.ProcessingResponse,
	caller filter.CallerContext,
	route *filter.RouteMutation,
) []*extproc.ProcessingResponse {
	if route == nil || route.Proxy == nil || responses[0].GetImmediateResponse() != nil {
		return responses
	}
	selection := route.Proxy
	if caller.Subject.Workload.UID == "" || !selection.Address.IsValid() ||
		selection.Address.Port() == 0 || selection.Address.Addr().Zone() != "" {
		return []*extproc.ProcessingResponse{
			immediateFromReply(filter.Reply{Status: 503, Details: "agentio_proxy_decision_invalid"}),
		}
	}
	data, err := json.Marshal(upstreamproxy.Decision{
		ProxyURL:     selection.URL,
		ProxyAddress: selection.Address,
	})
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
	out.DynamicMetadata.Fields[proxyMetadataNamespace] = structpb.NewStructValue(
		&structpb.Struct{Fields: map[string]*structpb.Value{
			proxyDecisionField: structpb.NewStringValue(string(data)),
		}},
	)
	return []*extproc.ProcessingResponse{out}
}

func translateProxyHeaders(
	st *filter.Stream,
	result *engine.RequestHeadersResult,
	logger logr.Logger,
) []*extproc.ProcessingResponse {
	responses := translateRequestHeadersResult(result, logger, st.Caller)
	if result.NeedsBody() {
		return responses
	}
	return withProxyDecision(responses, st.Caller, result.Route)
}

func translateProxyBody(st *filter.Stream, result *engine.RequestBodyResult) []*extproc.ProcessingResponse {
	return withProxyDecision(translateRequestBodyResult(result), st.Caller, result.Route)
}
