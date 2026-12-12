// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package xds

import (
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/pkg/model"
)

func clientVersion(node *corev3.Node) string {
	version := metadataString(node.GetMetadata(), "ISTIO_VERSION")
	if version == "" {
		version = node.GetUserAgentVersion()
	}
	return version
}

func metadataString(metadata *structpb.Struct, key string) string {
	if metadata == nil {
		return ""
	}
	return metadata.GetFields()[key].GetStringValue()
}

func typeAccess(class model.ClientClass, typeURL string) (known, allowed bool) {
	switch typeURL {
	case model.AddressType, model.WorkloadAuthorizationType:
		return true, class == model.ClientSharedZTunnel || class == model.ClientDedicatedZTunnel
	case model.TrafficPolicyType, model.SandboxType:
		return true, true
	case model.WorkloadType, model.SecurityProfileType:
		return true, class == model.ClientAgentioEgress || class == model.ClientEPE
	case model.ClusterType,
		model.EndpointType,
		model.ListenerType,
		model.RouteType,
		model.SecretType,
		model.ExtensionConfigurationType:
		return true, class == model.ClientAgentioEgress
	default:
		return false, false
	}
}

// scopeAllows checks ownership of generic gateway resources. Workload,
// Authorization, Sandbox, and TrafficPolicy visibility is handled by their generators.
func scopeAllows(scope model.ClientScope, resource model.Resource) bool {
	return scope.Class == model.ClientAgentioEgress &&
		resource.Facts.GatewayOwner != "" && resource.Facts.GatewayOwner == scope.GatewayKey
}
