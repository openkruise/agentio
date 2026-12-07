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
	"crypto/sha256"
	"fmt"
	"testing"

	udpa "github.com/cncf/xds/go/udpa/type/v1"
	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	internal "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	http "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/types/known/anypb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/model"
)

func TestNativeProxyFilterTrustDigests(t *testing.T) {
	check := func(t *testing.T, config *anypb.Any, values map[string]string) {
		t.Helper()
		var typed udpa.TypedStruct
		if err := config.UnmarshalTo(&typed); err != nil {
			t.Fatal(err)
		}
		fields := modulePolicy(&typed).GetFields()
		for key, bundle := range values {
			want := ""
			if bundle != "" {
				want = fmt.Sprintf("%x", sha256.Sum256([]byte(bundle)))
			}
			if fields[key] == nil || fields[key].GetStringValue() != want {
				t.Errorf("unexpected trust digest for %s", key)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		proxy  string
		origin string
	}{
		{"active proxy rules", "proxy CA", "origin CA"},
		{"rotated proxy", "new proxy CA", "origin CA"},
		{"missing proxy", "", "origin CA"},
		{"missing origin", "proxy CA", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resources, err := Build(Inputs{
				Gateway:             testGateway(nil),
				DiscoveryAddress:    "unused:15012",
				TrustDomain:         "cluster.local",
				ProxyTrustBundle:    tc.proxy,
				UpstreamTrustBundle: tc.origin,
			})
			if err != nil {
				t.Fatal(err)
			}
			routes := messagesOf(
				t,
				resources,
				model.RouteType,
				func() *route.RouteConfiguration { return new(route.RouteConfiguration) },
			)
			routeValues := map[string]string{"proxy_trust_bundle": tc.proxy, "native_origin_trust": tc.origin}
			for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
				check(t, routes[name].TypedPerFilterConfig["agentio.egress_authorization"], routeValues)
			}
			for _, host := range routes[HTTPForwardProxy].VirtualHosts {
				for _, r := range host.Routes {
					if r.GetMatch().GetConnectMatcher() != nil {
						check(t, r.TypedPerFilterConfig["agentio.egress_authorization"], routeValues)
					}
				}
			}
			listeners := messagesOf(
				t,
				resources,
				model.ListenerType,
				func() *listener.Listener { return new(listener.Listener) },
			)
			sni := findFilterChain(t, listeners[MainInternal], NativeProxySNIChain)
			for _, chain := range []*listener.FilterChain{sni, listeners[NativeProxyTunnel].FilterChains[0]} {
				check(
					t,
					chain.Filters[0].GetTypedConfig(),
					map[string]string{"proxy_trust": tc.proxy, "origin_trust": tc.origin},
				)
			}
		})
	}
}

func TestProxyUsesIndependentTrustAndIsolatedPools(t *testing.T) {
	input := Inputs{Gateway: testGateway(nil), DiscoveryAddress: "unused:15012", TrustDomain: "cluster.local"}
	if _, err := Build(input); err != nil {
		t.Fatalf("ordinary gateway requires a custom proxy CA: %v", err)
	}
	input.UpstreamTrustBundle = "origin trust"
	input.ProxyTrustBundle = "proxy trust"
	resources, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *cluster.Cluster { return new(cluster.Cluster) })
	for _, name := range []string{NativeProxyHTTP, NativeProxyHTTPS, NativeProxyTunnel, NativeProxyConnectHTTP, NativeProxyConnectTLS} {
		c := clusters[name]
		if c == nil {
			t.Fatalf("missing native cluster %s", name)
		}
		opts := new(http.HttpProtocolOptions)
		if err := c.TypedExtensionProtocolOptions[httpProtocolOptionsType].UnmarshalTo(opts); err != nil {
			t.Fatal(err)
		}
		if opts.GetExplicitHttpConfig().GetHttpProtocolOptions() == nil ||
			opts.CommonHttpProtocolOptions.GetMaxRequestsPerConnection().GetValue() != 1 {
			t.Fatalf("%s permits pooled tunnel reuse", name)
		}
		absolute := name == NativeProxyHTTP || name == NativeProxyHTTPS
		if opts.GetExplicitHttpConfig().GetHttpProtocolOptions().SendFullyQualifiedUrl != absolute {
			t.Fatalf("%s absolute-form=%t", name, !absolute)
		}
		if name != NativeProxyTunnel && c.GetType() != cluster.Cluster_ORIGINAL_DST {
			t.Fatalf("%s resolves an unpinned endpoint", name)
		}
		if c.GetOriginalDstLbConfig().GetUseHttpHeader() {
			t.Fatal("client header can select destination")
		}
	}
	proxyTLS := new(tls.UpstreamTlsContext)
	if err := clusters[NativeProxyHTTPS].TransportSocket.GetTypedConfig().UnmarshalTo(proxyTLS); err != nil {
		t.Fatal(err)
	}
	if proxyTLS.CommonTlsContext.GetValidationContext().TrustedCa.GetInlineString() != "proxy trust" {
		t.Fatal("proxy trust was replaced by origin trust")
	}
	tunnel := new(internal.InternalUpstreamTransport)
	if err := clusters[NativeProxyTunnel].TransportSocket.GetTypedConfig().UnmarshalTo(tunnel); err != nil {
		t.Fatal(err)
	}
	originTLS := new(tls.UpstreamTlsContext)
	if err := tunnel.TransportSocket.GetTypedConfig().UnmarshalTo(originTLS); err != nil {
		t.Fatal(err)
	}
	if originTLS.CommonTlsContext.GetValidationContext().TrustedCa.GetInlineString() != "origin trust" {
		t.Fatal("origin trust was replaced by proxy trust")
	}
	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *route.RouteConfiguration { return new(route.RouteConfiguration) },
	)
	for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		for _, host := range routes[name].VirtualHosts {
			for _, r := range host.Routes {
				if r.GetRoute().GetCluster() == "agentio.proxy.forward" {
					t.Fatal("proxy path routes through an unsupported adapter")
				}
				if r.GetRoute().GetCluster() == NativeProxyTunnel &&
					(r.GetRoute().RetryPolicy != nil || len(r.Match.DynamicMetadata) != 1) {
					t.Fatal("native route lacks final metadata gate or permits retries")
				}
			}
		}
	}
	input.LegacyGateway = true
	legacy, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range legacy {
		if resource.XDSName == NativeProxyHTTP {
			t.Fatal("legacy variant advertises unsupported proxy forwarding")
		}
	}
}

func TestOrdinaryPrimaryEPESkipRemainsValid(t *testing.T) {
	input := Inputs{
		Gateway: testGateway(&configv1.EgressGateway{ExtProc: &configv1.ExtProcProvider{
			Service: "epe",
			Port:    9002,
			Request: &configv1.ProcessingModeOptions{HeaderMode: configv1.HeaderSendMode_SKIP},
		}}),
		DiscoveryAddress:    "unused:15012",
		TrustDomain:         "cluster.local",
		UpstreamTrustBundle: "origin trust",
		ProxyTrustBundle:    "proxy trust",
	}
	if _, err := Build(input); err != nil {
		t.Fatal(err)
	}
}
