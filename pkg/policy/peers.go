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

package policy

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/types"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/krt"
)

// HostnameResolver resolves one hostname while registering any krt dependency
// carried by ctx. Production resolvers use a hostname-keyed DNS collection;
// tests may provide an in-memory implementation.
type HostnameResolver func(krt.HandlerContext, string) []netip.Addr

// TrafficPolicyInputs carries the collections and indexes a TrafficPolicy uses to resolve peers.
type TrafficPolicyInputs struct {
	RootNamespace string

	Services       krt.Collection[*corev1.Service]
	EndpointSlices krt.Collection[*discoveryv1.EndpointSlice]
	Pods           krt.Collection[*corev1.Pod]

	ServicesByNamespace     krt.Index[string, *corev1.Service]
	EndpointSlicesByService krt.Index[string, *discoveryv1.EndpointSlice]
	PodsByNamespace         krt.Index[string, *corev1.Pod]

	Resolve HostnameResolver
}

// validate reports missing collections up front.
func (i TrafficPolicyInputs) validate() error {
	switch {
	case i.Services == nil || i.ServicesByNamespace == nil:
		return fmt.Errorf("Kubernetes Service collection and namespace index are required")
	case i.EndpointSlices == nil || i.EndpointSlicesByService == nil:
		return fmt.Errorf("EndpointSlice collection and service index are required")
	case i.Pods == nil || i.PodsByNamespace == nil:
		return fmt.Errorf("Pod collection and namespace index are required")
	}
	return nil
}

type peerPod struct {
	name string
	ips  []corev1.PodIP
}

func projectPeerPod(p *corev1.Pod) peerPod {
	ips := p.Status.PodIPs
	if len(ips) == 0 && p.Status.PodIP != "" {
		ips = []corev1.PodIP{{IP: p.Status.PodIP}}
	}
	return peerPod{name: p.Name, ips: ips}
}

type workloadPeerResult struct {
	ref       *agentsv1alpha1.TrafficPolicyWorkloadRef
	addresses []*securityv1.Address
}

// Share lookups only within one compilation so each KRT context registers
// its own dependencies, including peers with no matches.
type peerCache struct {
	workloads []workloadPeerResult
	services  map[types.NamespacedName][]*securityv1.Address
}

func (cache *peerCache) resolveWorkload(
	ctx krt.HandlerContext,
	ref *agentsv1alpha1.TrafficPolicyWorkloadRef,
	inputs TrafficPolicyInputs,
) []*securityv1.Address {
	for _, hit := range cache.workloads {
		if hit.ref.Namespace == ref.Namespace && maps.Equal(hit.ref.Selector, ref.Selector) {
			return hit.addresses
		}
	}
	// PartialFetch still invalidates when a Pod enters or leaves the selector.
	pods := krt.PartialFetch(ctx, inputs.Pods, projectPeerPod, func(a, b peerPod) bool {
		return a.name == b.name && slices.Equal(a.ips, b.ips)
	}, krt.FilterLabel(ref.Selector), krt.FilterIndex(inputs.PodsByNamespace, ref.Namespace))
	slices.SortFunc(pods, func(a, b peerPod) int { return cmp.Compare(a.name, b.name) })
	var addresses []*securityv1.Address
	for _, pod := range pods {
		for _, ip := range pod.ips {
			addresses = appendAddress(addresses, ip.IP)
		}
	}
	cache.workloads = append(cache.workloads, workloadPeerResult{ref: ref, addresses: addresses})
	return addresses
}

func appendAddress(addresses []*securityv1.Address, value string) []*securityv1.Address {
	prefix, err := parsePrefix(value)
	if err != nil {
		return addresses
	}
	return append(addresses, &securityv1.Address{Address: prefix.Addr().AsSlice(), Length: uint32(prefix.Bits())})
}

func resolvePeers(
	ctx krt.HandlerContext,
	peers []agentsv1alpha1.TrafficPolicyPeer,
	policyNamespace string,
	inputs TrafficPolicyInputs,
	cache *peerCache,
) []*securityv1.Address {
	result := make([]*securityv1.Address, 0)
	for _, peer := range peers {
		switch {
		case peer.CIDR != "":
			result = appendAddress(result, peer.CIDR)
		case peer.Service != nil:
			result = append(result, cache.resolveService(ctx, peer.Service, policyNamespace, inputs)...)
		case peer.FQDN != "":
			resolved := []netip.Addr(nil)
			if inputs.Resolve != nil {
				resolved = inputs.Resolve(ctx, peer.FQDN)
			}
			for _, address := range resolved {
				if address.IsValid() {
					result = appendAddress(result, address.String())
				}
			}
		case peer.Workload != nil:
			result = append(result, cache.resolveWorkload(ctx, peer.Workload, inputs)...)
		}
	}
	return result
}

func parsePrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix, nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

type peerService struct {
	name, clusterIP string
}

type peerSlice struct {
	name      string
	endpoints []discoveryv1.Endpoint
}

func projectPeerSlice(s *discoveryv1.EndpointSlice) peerSlice {
	if s.AddressType == discoveryv1.AddressTypeFQDN {
		return peerSlice{name: s.Name}
	}
	return peerSlice{name: s.Name, endpoints: s.Endpoints}
}

func (a peerSlice) equal(b peerSlice) bool {
	// Readiness and ports do not change which addresses the policy covers.
	return a.name == b.name && slices.EqualFunc(a.endpoints, b.endpoints, func(x, y discoveryv1.Endpoint) bool {
		return slices.Equal(x.Addresses, y.Addresses)
	})
}

func (cache *peerCache) resolveService(
	ctx krt.HandlerContext,
	ref *agentsv1alpha1.TrafficPolicyServiceRef,
	policyNamespace string,
	inputs TrafficPolicyInputs,
) []*securityv1.Address {
	key := types.NamespacedName{Namespace: cmp.Or(ref.Namespace, policyNamespace), Name: cmp.Or(ref.Name, "*")}
	if hit, ok := cache.services[key]; ok {
		return hit
	}
	var filter krt.FetchOption
	if key.Name == "*" {
		filter = krt.FilterIndex(inputs.ServicesByNamespace, key.Namespace)
	} else {
		filter = krt.FilterKey(key.String())
	}
	services := krt.PartialFetchComparable(ctx, inputs.Services, func(s *corev1.Service) peerService {
		return peerService{name: s.Name, clusterIP: s.Spec.ClusterIP}
	}, filter)
	slices.SortFunc(services, func(a, b peerService) int { return cmp.Compare(a.name, b.name) })
	var addresses []*securityv1.Address
	for _, service := range services {
		if service.clusterIP != "" && service.clusterIP != corev1.ClusterIPNone {
			addresses = appendAddress(addresses, service.clusterIP)
		}
		parts := krt.PartialFetch(ctx, inputs.EndpointSlices, projectPeerSlice, peerSlice.equal,
			krt.FilterIndex(inputs.EndpointSlicesByService, key.Namespace+"/"+service.name))
		slices.SortFunc(parts, func(a, b peerSlice) int { return cmp.Compare(a.name, b.name) })
		for _, part := range parts {
			for _, endpoint := range part.endpoints {
				for _, ip := range endpoint.Addresses {
					addresses = appendAddress(addresses, ip)
				}
			}
		}
	}
	if cache.services == nil {
		cache.services = make(map[types.NamespacedName][]*securityv1.Address)
	}
	cache.services[key] = addresses
	return addresses
}
