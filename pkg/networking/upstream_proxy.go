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
	udpa "github.com/cncf/xds/go/udpa/type/v1"
	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	common "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	state "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tcp "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	internal "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	upstream "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/features"
)

// Upstream proxy listener, cluster, and filter-chain names.
const (
	UpstreamProxyTunnel = "agentio.proxy.tunnel"
	ProxySNIChain       = "proxy-sni"
)

const proxyAuthorizedState = "agentio.proxy.authorized"

// The authorized CONNECT parameters also key the internal upstream pool.
func (b *resourceBuilder) proxyTunnelStateFilter() *hcm.HttpFilter {
	return httpFilter(proxyAuthorizedState, b.pack(&state.Config{OnRequestHeaders: []*common.FilterStateValue{
		{
			Key:                &common.FilterStateValue_ObjectKey{ObjectKey: proxyAuthorizedState},
			FactoryKey:         "envoy.hashable_string",
			SkipIfEmpty:        true,
			SharedWithUpstream: common.FilterStateValue_ONCE,
			Value: &common.FilterStateValue_FormatString{
				FormatString: formatString("%FILTER_STATE(" + proxyAuthorizedState + ":PLAIN)%"),
			},
		},
	}}))
}

func (b *resourceBuilder) proxyTunnelCluster(settings *configv1.UpstreamTlsSettings) *cluster.Cluster {
	c := b.buildInternalCluster(UpstreamProxyTunnel)
	c.ConnectTimeout = durationpb.New(features.GatewayConnectTimeout)
	socket := b.tlsOriginateSocket(settings, b.upstreamTrustBundle)
	c.TransportSocket = &core.TransportSocket{
		Name: "envoy.transport_sockets.internal_upstream",
		ConfigType: &core.TransportSocket_TypedConfig{
			TypedConfig: b.pack(&internal.InternalUpstreamTransport{TransportSocket: socket}),
		},
	}
	c.TypedExtensionProtocolOptions = map[string]*anypb.Any{
		httpProtocolOptionsType: b.pack(&upstream.HttpProtocolOptions{
			CommonHttpProtocolOptions: &core.HttpProtocolOptions{MaxRequestsPerConnection: wrapperspb.UInt32(1)},
			UpstreamProtocolOptions: &upstream.HttpProtocolOptions_AutoConfig{
				AutoConfig: &upstream.HttpProtocolOptions_AutoHttpConfig{
					HttpProtocolOptions:  &core.Http1ProtocolOptions{EnableTrailers: true},
					Http2ProtocolOptions: &core.Http2ProtocolOptions{},
				},
			},
		}),
	}
	return c
}

func (b *resourceBuilder) proxyTunnelNetworkFilters(
	sni bool,
	tcpProxy *tcp.TcpProxy,
) []*listener.Filter {
	denied := make([]any, 0)
	for _, cidr := range b.egressAuthorization.EffectiveDeniedCIDRs() {
		denied = append(denied, cidr)
	}
	gate := networkFilter("agentio.proxy", b.pack(&udpa.TypedStruct{
		TypeUrl: "type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter",
		Value: b.structure(map[string]any{
			"dynamic_module_config": egressModuleConfig(),
			"filter_name":           "envoy_agentio_proxy",
			"filter_config": map[string]any{
				"@type": "type.googleapis.com/google.protobuf.Struct",
				"value": map[string]any{
					"sni":          sni,
					"dns":          b.rustDNSSettings(),
					"denied_cidrs": denied,
				},
			},
		}),
	}))
	tcpProxy.StatPrefix = UpstreamProxyTunnel
	tcpProxy.MaxConnectAttempts = wrapperspb.UInt32(1)
	tcpProxy.TunnelingConfig = &tcp.TcpProxy_TunnelingConfig{Hostname: "%FILTER_STATE(envoy.string:PLAIN)%"}
	return []*listener.Filter{gate, networkFilter("envoy.filters.network.tcp_proxy", b.pack(tcpProxy))}
}

func (b *resourceBuilder) proxyTunnelListener() *listener.Listener {
	return &listener.Listener{
		Name: UpstreamProxyTunnel,
		ListenerSpecifier: &listener.Listener_InternalListener{
			InternalListener: &listener.Listener_InternalListenerConfig{},
		},
		FilterChains: []*listener.FilterChain{{Filters: b.proxyTunnelNetworkFilters(false, &tcp.TcpProxy{
			ClusterSpecifier: &tcp.TcpProxy_Cluster{Cluster: UpstreamProxyHTTP},
			IdleTimeout:      durationpb.New(0), // The HTTP stream owns the idle timeout.
		})}},
	}
}
