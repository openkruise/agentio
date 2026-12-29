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
	"errors"
	"fmt"
	"slices"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"

	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
)

func newSystemSecurityProfile(
	configurations krt.Singleton[configuration],
	inputs policy.TrafficPolicyInputs, failures *failureRecorder, options collectionOptions,
) krt.Collection[policy.CompiledSecurityProfile] {
	return krt.NewCollection(
		configurations.AsCollection(),
		func(ctx krt.HandlerContext, current configuration) *policy.CompiledSecurityProfile {
			var protected []string
			var allowed []agents.TCPMatch
			var portErr error
			for _, backend := range current.Config.GetProtectedBackends() {
				key := backend.Namespace + "/" + backend.Name
				service := krt.FetchOne(ctx, inputs.Services, krt.FilterKey(key))
				if service == nil {
					continue
				}
				svc := *service
				ports, err := allowedServicePorts(svc, backend.AllowPorts)
				if err != nil {
					// Drop this Service's exceptions but keep protecting its current addresses.
					portErr = errors.Join(portErr, err)
				}
				ips := svc.Spec.ClusterIPs
				if len(ips) == 0 {
					ips = []string{svc.Spec.ClusterIP}
				}
				for _, ip := range ips {
					if ip == "" || ip == corev1.ClusterIPNone {
						continue
					}
					protected = append(protected, ip)
					if len(ports) > 0 {
						allowed = append(allowed, agents.TCPMatch{CIDRs: []string{ip}, Ports: ports})
					}
				}

				for _, slice := range krt.Fetch(ctx, inputs.EndpointSlices,
					krt.FilterIndex(inputs.EndpointSlicesByService, key)) {
					if slice.AddressType == discoveryv1.AddressTypeFQDN {
						continue
					}
					for _, ep := range slice.Endpoints {
						protected = append(protected, ep.Addresses...)
					}
				}
			}
			// Keep the binding stable so adding the first or removing the last
			// protected Service only changes the shared profile.
			profile := model.SecurityProfile{
				Name:   model.SystemSecurityProfileName,
				UID:    model.SystemSecurityProfileName,
				Global: true,
				Spec:   agents.SecurityProfileSpec{TCPRules: systemTCPRules(protected, allowed)},
			}
			compiled, err := policy.CompileSecurityProfile(ctx, profile, inputs)
			if err != nil {
				failures.record("SecurityProfile", profile.ResourceName(), err)
				ctx.DiscardResult()
				return nil
			}
			// User priorities start at zero. Reserve the first position in the binding only.
			compiled.Attachment.Priority = -1
			if portErr != nil {
				failures.record("SecurityProfile", profile.ResourceName(), portErr)
			} else {
				failures.clear("SecurityProfile", profile.ResourceName())
			}
			return compiled
		},
		options("system-security-profile")...)
}

func allowedServicePorts(svc *corev1.Service, ports []int32) ([]int32, error) {
	for _, port := range ports {
		if !slices.ContainsFunc(svc.Spec.Ports, func(p corev1.ServicePort) bool {
			return p.Port == port && (p.Protocol == "" || p.Protocol == corev1.ProtocolTCP)
		}) {
			return nil, fmt.Errorf("Service %s/%s: allowPorts requires declared TCP ports, got %d",
				svc.Namespace, svc.Name, port)
		}
	}
	ports = slices.Clone(ports)
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

func systemTCPRules(protected []string, allowed []agents.TCPMatch) []agents.TCPRule {
	if len(protected) == 0 {
		return nil // Empty CIDRs would deny every destination.
	}
	var rules []agents.TCPRule
	// First match wins. Exceptions apply only to Service VIPs, never backend IPs.
	if len(allowed) > 0 {
		rules = append(rules, agents.TCPRule{
			Name:   "allow-service-ports",
			Action: agents.TCPActionAllow,
			Match:  allowed,
		})
	}
	slices.Sort(protected)
	return append(rules, agents.TCPRule{
		Name:   "deny-system-services",
		Action: agents.TCPActionDeny,
		Match:  []agents.TCPMatch{{CIDRs: slices.Compact(protected)}},
	})
}
