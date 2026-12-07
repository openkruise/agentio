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
	"slices"
	"testing"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/model"

	matcher "github.com/cncf/xds/go/xds/type/matcher/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
)

// Ordinary CONNECT and HTTP route assertions use this helper.
func ordinaryRoutes(host *route.VirtualHost) []*route.Route {
	result := make([]*route.Route, 0, len(host.Routes))
	for _, r := range host.Routes {
		if r.Name != NativeProxyHTTP && r.Name != NativeProxyHTTPS && r.Name != NativeProxyTunnel {
			result = append(result, r)
		}
	}
	return result
}

func ordinaryHTTPAction(match *matcher.Matcher_OnMatch) string {
	if match.GetMatcher() != nil {
		return match.GetMatcher().GetOnNoMatch().GetAction().GetName()
	}
	return match.GetAction().GetName()
}

func TestProxyNeverEmitsAdapterRoutes(t *testing.T) {
	resources, err := Build(
		Inputs{
			DiscoveryAddress: "agentiod.agentio-system.svc:15012",
			TrustDomain:      "cluster.local",
			Gateway:          testGateway(nil),
			GlobalExtProc:    &configv1.ExtProcProvider{Service: "epe", Port: 9002},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *route.RouteConfiguration { return new(route.RouteConfiguration) },
	)
	for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		for _, host := range routes[name].VirtualHosts {
			for _, entry := range host.Routes {
				if entry.GetRoute().GetCluster() == "agentio.proxy.forward" {
					t.Fatal("removed Go forward route emitted")
				}
			}
		}
	}
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listener.Listener { return new(listener.Listener) },
	)
	for _, name := range []string{MainInternal, MainForward} {
		chain := findFilterChain(t, listeners[name], forwardHTTPChain)
		manager := new(hcm.HttpConnectionManager)
		if err := chain.Filters[0].GetTypedConfig().UnmarshalTo(manager); err != nil {
			t.Fatal(err)
		}
		if manager.GetHttpProtocolOptions().GetAllowAbsoluteUrl() == nil ||
			manager.GetHttpProtocolOptions().GetAllowAbsoluteUrl().GetValue() {
			t.Fatalf("native %s accepts absolute-form", name)
		}
		filters := httpFilterNames(manager)
		for _, required := range []string{"agentio.proxy.protocol", "agentio.proxy.isolation"} {
			if !slices.Contains(filters, required) {
				t.Fatalf("native %s missing %s", name, required)
			}
		}
	}
}

func TestServiceEntryUsesEPEProxyFilters(t *testing.T) {
	gateway := testGateway(&configv1.EgressGateway{
		ServiceEntries: []*configv1.EgressServiceEntry{{
			Hosts:     []string{"api.example.com"},
			Endpoints: []*configv1.EgressServiceEntryEndpoint{{Address: "203.0.113.10"}},
		}},
	})
	resources, err := Build(Inputs{
		DiscoveryAddress: "agentiod.agentio-system.svc:15012",
		TrustDomain:      "cluster.local",
		Gateway:          gateway,
		GlobalExtProc:    &configv1.ExtProcProvider{Service: "epe", Port: 9002},
	})
	if err != nil {
		t.Fatal(err)
	}
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listener.Listener { return new(listener.Listener) },
	)
	for _, listenerName := range []string{MainInternal, MainForward} {
		chain := findFilterChain(t, listeners[listenerName], "service-entry|203.0.113.10|http")
		manager := new(hcm.HttpConnectionManager)
		if err := chain.Filters[0].GetTypedConfig().UnmarshalTo(manager); err != nil {
			t.Fatal(err)
		}
		names := httpFilterNames(manager)
		for _, name := range []string{"agentio.proxy.protocol", "agentio.proxy.isolation"} {
			if !slices.Contains(names, name) {
				t.Fatalf("%s missing %s: %v", listenerName, name, names)
			}
		}
	}
}
