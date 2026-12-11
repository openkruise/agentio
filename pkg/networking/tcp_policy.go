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

package networking

import (
	udpatypev1 "github.com/cncf/xds/go/udpa/type/v1"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
)

type tcpDestinationMode string

const (
	tcpOriginalDst    tcpDestinationMode = "ORIGINAL_DST"
	tcpDynamicForward tcpDestinationMode = "DYNAMIC_FORWARD"
	tcpProxyEndpoint  tcpDestinationMode = "PROXY_ENDPOINT"
)

func (b *resourceBuilder) tcpPolicyFilter(mode tcpDestinationMode) *listenerv3.Filter {
	if filter := b.tcpPolicyFilters[mode]; filter != nil {
		return filter
	}

	denied := make([]any, 0)
	for _, cidr := range b.egressAuthorization.EffectiveDeniedCIDRs() {
		denied = append(denied, cidr)
	}
	settings := map[string]any{
		"mode":         string(mode),
		"denied_cidrs": denied,
	}
	if mode != tcpOriginalDst {
		settings["dns"] = b.rustDNSSettings()
	}
	filter := networkFilter("agentio.tcp_policy", b.pack(&udpatypev1.TypedStruct{
		TypeUrl: "type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter",
		Value: b.structure(map[string]any{
			"dynamic_module_config": egressModuleConfig(),
			"filter_name":           "envoy_agentio_tcp_policy",
			"filter_config": map[string]any{
				"@type": "type.googleapis.com/google.protobuf.Struct",
				"value": settings,
			},
		}),
	}))
	if b.tcpPolicyFilters == nil {
		b.tcpPolicyFilters = make(map[tcpDestinationMode]*listenerv3.Filter)
	}
	b.tcpPolicyFilters[mode] = filter
	return filter
}
