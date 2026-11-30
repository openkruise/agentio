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
	"testing"

	matcher "github.com/cncf/xds/go/xds/type/matcher/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"

	"github.com/openkruise/agentio/pkg/model"
)

// Existing behavior assertions inspect the ordinary CONNECT and HTTP routes;
// the separate metadata-selected proxy route is checked below.
func ordinaryRoutes(host *route.VirtualHost) []*route.Route {
	var result []*route.Route
	for _, r := range host.Routes {
		if r.GetRoute().GetCluster() != model.UpstreamProxyForwardCluster {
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

func TestProxyRoutesRequirePrivateGrantMetadata(t *testing.T) {
	resources, err := Build(
		Inputs{
			DiscoveryAddress: "agentiod.agentio-system.svc:15012",
			TrustDomain:      "cluster.local",
			Gateway:          testGateway(nil),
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
			p := host.Routes[0]
			if p.GetRoute().GetCluster() != model.UpstreamProxyForwardCluster || p.GetRoute().RetryPolicy != nil ||
				len(p.GetMatch().DynamicMetadata) != 1 ||
				p.GetMatch().GetDynamicMetadata()[0].GetFilter() != "agentio.proxy" {
				t.Fatalf("proxy route is not protected or has retries: %v", p)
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
		chain := findFilterChain(t, listeners[name], proxyManagedHTTPChain)
		manager := new(hcm.HttpConnectionManager)
		if err := chain.Filters[0].GetTypedConfig().UnmarshalTo(manager); err != nil {
			t.Fatal(err)
		}
		if manager.GetHttpProtocolOptions().GetAllowAbsoluteUrl() == nil ||
			manager.GetHttpProtocolOptions().GetAllowAbsoluteUrl().GetValue() {
			t.Fatalf("managed %s accepts absolute-form", name)
		}
	}
}
