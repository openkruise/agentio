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

package compiler

import (
	"net/netip"
	"slices"

	"google.golang.org/protobuf/proto"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/krt"
)

// An egressIPSource reads cluster state with krt.Fetch and returns the current
// IPs reserved for internal use. Removing an IP from one source leaves any
// other source's restriction in place.
type egressIPSource func(krt.HandlerContext, *configv1.AgentioConfig) []string

type gatewayAuthorization struct {
	configured   *configv1.EgressAuthorization
	dynamicCIDRs []string
}

func (gatewayAuthorization) ResourceName() string { return "gateway-egress-authorization" }

func (a gatewayAuthorization) Equals(other gatewayAuthorization) bool {
	return proto.Equal(a.configured, other.configured) && slices.Equal(a.dynamicCIDRs, other.dynamicCIDRs)
}

// Project one stable address set for all gateways. Readiness, port and
// EndpointSlice ordering changes alone must not republish listeners or routes.
func newGatewayAuthorization(
	configurations krt.Singleton[configuration],
	options collectionOptions,
	sources ...egressIPSource,
) krt.Collection[gatewayAuthorization] {
	return krt.NewCollection(
		configurations.AsCollection(),
		func(ctx krt.HandlerContext, current configuration) *gatewayAuthorization {
			var denied []string
			for _, source := range sources {
				for _, raw := range source(ctx, current.Config) {
					ip, err := netip.ParseAddr(raw)
					if err != nil {
						log.Warn("invalid dynamic egress address", "address", raw, "error", err)
						continue
					}
					ip = ip.Unmap()
					denied = append(denied, netip.PrefixFrom(ip, ip.BitLen()).String())
				}
			}
			slices.Sort(denied)
			return &gatewayAuthorization{
				configured:   current.Config.GetEgressAuthorization(),
				dynamicCIDRs: slices.Compact(denied),
			}
		},
		options("gateway-egress-authorization")...)
}

// serviceIPs includes all backend addresses, even when an endpoint is
// starting or draining and is ineligible for internal EDS traffic.
func serviceIPs(ctx krt.HandlerContext, inputs Inputs, base baseIndexes, ref *configv1.ServiceReference) []string {
	if ref == nil {
		return nil
	}
	service, endpoints := gatewayServiceEndpoints(ctx, inputs, base, ref.GetNamespace(), ref.GetName())
	if service == nil {
		return nil
	}
	addresses := slices.Clone(service.Addresses)
	for _, ep := range endpoints {
		addresses = append(addresses, ep.Address)
	}
	return addresses
}
