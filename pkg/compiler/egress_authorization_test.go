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
	"slices"
	"testing"

	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/proto"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
)

func TestGatewayAuthorizationSources(t *testing.T) {
	options := krt.NewOptionsBuilder(t.Context().Done(), "", nil)
	config := krt.NewStatic(&configuration{}, true, options.WithName("configuration")...)
	first := krt.NewStatic(&model.Service{Hostname: "one", Addresses: []string{"2001:db8::1", "::ffff:10.0.0.2"}},
		true, options.WithName("first")...)
	second := krt.NewStatic(&model.Service{Hostname: "two", Addresses: []string{"10.0.0.2"}},
		true, options.WithName("second")...)
	authz := newGatewayAuthorization(config, options.WithName,
		func(ctx krt.HandlerContext, _ *configv1.AgentioConfig) []string {
			return krt.FetchOne(ctx, first.AsCollection()).Addresses
		},
		func(ctx krt.HandlerContext, _ *configv1.AgentioConfig) []string {
			return krt.FetchOne(ctx, second.AsCollection()).Addresses
		},
	)
	expect := func(want ...string) {
		t.Helper()
		testutil.Eventually(t, func() bool {
			got := authz.List()
			return len(got) == 1 && slices.Equal(got[0].dynamicCIDRs, want)
		}, "union of dynamic egress IP sources")
	}
	expect("10.0.0.2/32", "2001:db8::1/128")
	first.Set(&model.Service{Hostname: "one"})
	expect("10.0.0.2/32")
	second.Set(&model.Service{Hostname: "two"})
	expect()
}

func TestGatewayAuthorizationFollowsSandboxService(t *testing.T) {
	fixture := newIncrementalFixture(t)
	service := model.Service{
		Namespace: "system",
		Name:      "traffic-extension",
		Hostname:  "traffic-extension.system.svc.cluster.local",
		Addresses: []string{"10.96.0.8", "fd00::8"},
		Ports:     []model.ServicePort{{Name: "grpc", Port: 9002, TargetPort: 9002}},
	}
	config := &configv1.AgentioConfig{
		SandboxExtProc: &configv1.ExtProcProvider{
			FailureModeAllow: true,
			ServiceRef:       &configv1.ServiceReference{Namespace: service.Namespace, Name: service.Name},
		},
		EgressAuthorization: &configv1.EgressAuthorization{DeniedCidrs: []string{"192.0.2.0/24"}},
		EgressGateways: []*configv1.EgressGateway{
			{Namespace: "demo", Name: "inherit"},
			{Namespace: "demo", Name: "disabled", ExtProc: &configv1.ExtProcProvider{}},
		},
	}
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{ResourceVersion: "1", Value: config})
	waitSynced(t, fixture.compiler)
	expect := func(extra ...string) {
		t.Helper()
		want := (&configv1.EgressAuthorization{DeniedCidrs: extra}).EffectiveDeniedCIDRs()
		testutil.Eventually(t, func() bool {
			snapshot := currentSnapshot(t, fixture.compiler)
			for _, gateway := range config.EgressGateways {
				if !gatewayPoliciesMatch(t, snapshot, "demo/"+gateway.Name, want) {
					return false
				}
			}
			return true
		}, "native HTTP and TCP policies include current service and endpoint IPs")
	}
	expect("192.0.2.0/24")
	fixture.services.ConditionalUpdateObject(service)
	expect("192.0.2.0/24", "10.96.0.8/32", "fd00::8/128")
	ep := model.Endpoint{ServiceKey: service.ResourceName(), Address: "10.0.0.1", PortName: "grpc", Port: 9002}
	fixture.endpoints.ConditionalUpdateObject(ep)
	expect("192.0.2.0/24", "10.96.0.8/32", "fd00::8/128", "10.0.0.1/32")
	service.Addresses = nil
	fixture.services.ConditionalUpdateObject(service)
	next := proto.Clone(config).(*configv1.AgentioConfig)
	next.EgressAuthorization = &configv1.EgressAuthorization{}
	next.SandboxExtProc.Tls = &configv1.ExtProcTLSSettings{
		Mode:          configv1.ExtProcTLSSettings_MUTUAL,
		PeerSpiffeIds: []string{"spiffe://cluster.local/ns/system/sa/epe"},
	}
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{ResourceVersion: "2", Value: next})
	expect("10.0.0.1/32")
	draining := model.Endpoint{ServiceKey: service.ResourceName(), Address: "fd00::2", Port: 9002, Terminating: true}
	fixture.endpoints.ConditionalUpdateObject(draining)
	fixture.endpoints.DeleteObject(ep.ResourceName())
	expect("fd00::2/128")
	dns := proto.Clone(next).(*configv1.AgentioConfig)
	dns.SandboxExtProc = &configv1.ExtProcProvider{Service: "external.example.org"}
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{ResourceVersion: "3", Value: dns})
	expect()
}

func gatewayPoliciesMatch(t *testing.T, snapshot model.ResourceSet, gateway string, want []string) bool {
	t.Helper()
	prefix := gateway + "|agentio-egress|"
	for _, name := range []string{networking.HTTPForwardProxy, networking.TLSConnectOriginate} {
		resource, ok := snapshot.Get(model.ResourceKey{TypeURL: model.RouteType, Name: prefix + name})
		if !ok {
			return false
		}
		route := new(routev3.RouteConfiguration)
		if err := resource.Value.UnmarshalTo(route); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(gatewayDeniedCIDRs(t, route.TypedPerFilterConfig["agentio.egress_authorization"]), want) {
			return false
		}
	}
	for name, chains := range map[string][]string{
		networking.MainInternal: {"forward-tcp", "forward-tls"},
		networking.MainForward:  {"forward-tcp"},
	} {
		resource, ok := snapshot.Get(model.ResourceKey{TypeURL: model.ListenerType, Name: prefix + name})
		if !ok {
			return false
		}
		listener := new(listenerv3.Listener)
		if err := resource.Value.UnmarshalTo(listener); err != nil {
			t.Fatal(err)
		}
		for _, chain := range chains {
			idx := slices.IndexFunc(
				listener.FilterChains,
				func(c *listenerv3.FilterChain) bool { return c.Name == chain },
			)
			if idx < 0 {
				return false
			}
			filters := listener.FilterChains[idx].Filters
			policy := slices.IndexFunc(
				filters,
				func(f *listenerv3.Filter) bool { return f.Name == "agentio.tcp_policy" },
			)
			if policy < 0 || !slices.Equal(gatewayDeniedCIDRs(t, filters[policy].GetTypedConfig()), want) {
				return false
			}
		}
	}
	return true
}
