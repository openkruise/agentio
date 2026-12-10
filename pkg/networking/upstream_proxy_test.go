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

	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	internal "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	http "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/model"
)

func TestProxyUsesIndependentTrustAndIsolatedPools(t *testing.T) {
	input := Inputs{Gateway: testGateway(nil), DiscoveryAddress: "unused:15012", TrustDomain: "cluster.local"}
	if _, err := Build(input); err != nil {
		t.Fatalf("ordinary gateway requires a custom proxy CA: %v", err)
	}
	input.UpstreamTrustBundle = "origin trust"
	input.ProxyTrustBundle = "proxy trust"
	cipherSuites := []string{"ECDHE-RSA-AES128-GCM-SHA256"}
	input.Gateway = testGateway(&configv1.EgressGateway{Tls: &configv1.GatewayTlsSettings{
		Origination: &configv1.UpstreamTlsSettings{
			MinProtocolVersion: configv1.UpstreamTlsSettings_TLSV1_3,
			CipherSuites:       cipherSuites,
		},
	}})
	resources, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *cluster.Cluster { return new(cluster.Cluster) })
	for _, name := range []string{UpstreamProxyHTTP, UpstreamProxyHTTPS, UpstreamProxyTunnel} {
		c := clusters[name]
		if c == nil {
			t.Fatalf("missing proxy cluster %s", name)
		}
		opts := new(http.HttpProtocolOptions)
		if err := c.TypedExtensionProtocolOptions[httpProtocolOptionsType].UnmarshalTo(opts); err != nil {
			t.Fatal(err)
		}
		if opts.GetCommonHttpProtocolOptions().GetMaxRequestsPerConnection().GetValue() != 1 {
			t.Fatalf("%s permits pooled tunnel reuse", name)
		}
		if name == UpstreamProxyTunnel {
			auto := opts.GetAutoConfig()
			if !auto.GetHttpProtocolOptions().GetEnableTrailers() || auto.GetHttp2ProtocolOptions() == nil {
				t.Fatal("tunnel must negotiate HTTP/1.1 with trailers or HTTP/2 with the origin")
			}
		} else {
			if !opts.GetExplicitHttpConfig().GetHttpProtocolOptions().GetSendFullyQualifiedUrl() {
				t.Fatalf("%s must use HTTP/1.1 absolute-form forwarding", name)
			}
			if c.GetType() != cluster.Cluster_ORIGINAL_DST {
				t.Fatalf("%s resolves an unpinned endpoint", name)
			}
		}
		if c.GetOriginalDstLbConfig().GetUseHttpHeader() {
			t.Fatal("client header can select destination")
		}
	}
	proxyTLS := new(tls.UpstreamTlsContext)
	if err := clusters[UpstreamProxyHTTPS].TransportSocket.GetTypedConfig().UnmarshalTo(proxyTLS); err != nil {
		t.Fatal(err)
	}
	if proxyTLS.CommonTlsContext.GetValidationContext().TrustedCa.GetInlineString() != "proxy trust" {
		t.Fatal("proxy trust was replaced by origin trust")
	}
	tunnel := new(internal.InternalUpstreamTransport)
	if err := clusters[UpstreamProxyTunnel].TransportSocket.GetTypedConfig().UnmarshalTo(tunnel); err != nil {
		t.Fatal(err)
	}
	originTLS := new(tls.UpstreamTlsContext)
	if err := tunnel.TransportSocket.GetTypedConfig().UnmarshalTo(originTLS); err != nil {
		t.Fatal(err)
	}
	if originTLS.CommonTlsContext.GetValidationContext().TrustedCa.GetInlineString() != "origin trust" {
		t.Fatal("origin trust was replaced by proxy trust")
	}
	for name, context := range map[string]*tls.UpstreamTlsContext{"proxy": proxyTLS, "origin": originTLS} {
		params := context.GetCommonTlsContext().GetTlsParams()
		if params.GetTlsMinimumProtocolVersion() != tls.TlsParameters_TLSv1_3 ||
			!slices.Equal(params.GetCipherSuites(), cipherSuites) {
			t.Fatalf("%s TLS parameters = %v", name, params)
		}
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
				if r.GetRoute().GetCluster() == UpstreamProxyTunnel &&
					(r.GetRoute().RetryPolicy != nil || len(r.Match.DynamicMetadata) != 1) {
					t.Fatal("proxy route lacks final metadata gate or permits retries")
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
		if resource.XDSName == UpstreamProxyHTTP {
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
