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
	"strconv"

	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	structpb "google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// These names form the route metadata emitted by the ext_proc adapter.
const (
	routeMetadataNamespace = "agentio.route"
	routeUpstreamField     = "upstream"
	upstreamAddressField   = "address"
	upstreamIPField        = "ip"
	upstreamPortField      = "port"
)

// applyRouteMutation translates routing intent without choosing a cluster type.
// Always clone before writing: passthrough responses may be shared singletons.
// A local reply never carries route metadata or requests cache invalidation.
func applyRouteMutation(
	response *extProcPb.ProcessingResponse,
	route *filter.RouteMutation,
	caller filter.CallerContext,
) *extProcPb.ProcessingResponse {
	if route == nil || response.GetImmediateResponse() != nil {
		return response
	}
	// Never send an unresolved policy destination to the gateway.
	if route.Destination != nil && route.Upstream == nil {
		return invalidRouteMutationDeny
	}
	if err := route.Validate(); err != nil {
		return invalidRouteMutationDeny
	}
	if route.Upstream == nil && route.Proxy == nil && !route.ClearCache {
		return response
	}

	out := cloneResponse(response)
	var common *extProcPb.CommonResponse
	switch r := out.Response.(type) {
	case *extProcPb.ProcessingResponse_RequestHeaders:
		if r.RequestHeaders.Response == nil {
			r.RequestHeaders.Response = &extProcPb.CommonResponse{}
		}
		common = r.RequestHeaders.Response
	case *extProcPb.ProcessingResponse_RequestBody:
		if r.RequestBody.Response == nil {
			r.RequestBody.Response = &extProcPb.CommonResponse{}
		}
		common = r.RequestBody.Response
	default:
		return invalidRouteMutationDeny
	}
	if route.ClearCache {
		common.ClearRouteCache = true
		// Envoy honors clear_route_cache only when header_mutation is present.
		if common.HeaderMutation == nil {
			common.HeaderMutation = &extProcPb.HeaderMutation{}
		}
	}
	if route.Upstream == nil && route.Proxy == nil {
		return out
	}
	if out.DynamicMetadata == nil {
		out.DynamicMetadata = &structpb.Struct{}
	}
	if out.DynamicMetadata.Fields == nil {
		out.DynamicMetadata.Fields = map[string]*structpb.Value{}
	}
	if route.Proxy != nil {
		if caller.Subject.Workload.UID == "" || route.Proxy.OriginAuthority == "" {
			return immediateFromReply(filter.Reply{Status: 503, Details: "agentio_proxy_decision_invalid"})
		}
		out.DynamicMetadata.Fields[proxyMetadataNamespace] = proxyMetadata(route.Proxy)
		return out
	}

	address := *route.Upstream.Address
	namespace := metadataObject(out.DynamicMetadata, routeMetadataNamespace)
	if namespace == nil {
		return invalidRouteMutationDeny
	}
	upstream := metadataObject(namespace, routeUpstreamField)
	if upstream == nil {
		return invalidRouteMutationDeny
	}
	// An already encoded destination must agree with the new mutation.
	if existing, ok := upstream.Fields[upstreamAddressField]; ok && existing.GetStringValue() != address.String() {
		return conflictingUpstreamTargetDeny
	}
	upstream.Fields[upstreamAddressField] = structpb.NewStringValue(address.String())
	upstream.Fields[upstreamIPField] = structpb.NewStringValue(address.Addr().String())
	upstream.Fields[upstreamPortField] = structpb.NewStringValue(strconv.Itoa(int(address.Port())))
	return out
}

// metadataObject preserves existing object fields and refuses incompatible
// values. Its caller owns the parent and may mutate the returned object.
func metadataObject(parent *structpb.Struct, key string) *structpb.Struct {
	if value, ok := parent.Fields[key]; ok {
		object := value.GetStructValue()
		if object != nil && object.Fields == nil {
			object.Fields = map[string]*structpb.Value{}
		}
		return object
	}
	object := &structpb.Struct{Fields: map[string]*structpb.Value{}}
	parent.Fields[key] = structpb.NewStructValue(object)
	return object
}

func responseUpstream(response *extProcPb.ProcessingResponse) *structpb.Struct {
	return response.GetDynamicMetadata().GetFields()[routeMetadataNamespace].
		GetStructValue().GetFields()[routeUpstreamField].GetStructValue()
}
