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
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	upstream "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/clienttrust"
	"github.com/openkruise/agentio/pkg/features"
)

// Native upstream proxy listener, cluster, and filter-chain names.
const (
	NativeProxyTunnel      = "agentio.proxy.native.tunnel"
	NativeProxyConnectHTTP = "agentio.proxy.native.connect.http"
	NativeProxyConnectTLS  = "agentio.proxy.native.connect.https"
	NativeProxySNIChain    = "native-proxy-sni"
)

// Authorization filters compare bundle identities across RDS and LDS. An
// empty identity preserves their missing-trust check.
func trustBundleDigest(bundle string) string {
	if bundle == "" {
		return ""
	}
	return clienttrust.Digest([]byte(bundle))
}

func (b *resourceBuilder) nativeProxyTLS(settings *configv1.UpstreamTlsSettings) *core.TransportSocket {
	socket := b.buildTLSOriginateCluster(NativeProxyConnectTLS, settings).TransportSocket
	context := new(tls.UpstreamTlsContext)
	if err := socket.GetTypedConfig().UnmarshalTo(context); err != nil {
		b.err = err
		return nil
	}
	// Keep the generated socket valid without requiring a custom CA file.
	// Authorization rejects HTTPS proxies when proxyTrustBundle is empty.
	ca := &core.DataSource{Specifier: &core.DataSource_Filename{Filename: features.ResolveGatewayRootCAPath()}}
	if b.proxyTrustBundle != "" {
		ca = &core.DataSource{Specifier: &core.DataSource_InlineString{InlineString: b.proxyTrustBundle}}
	}
	context.CommonTlsContext.GetValidationContext().TrustedCa = ca
	socket.ConfigType = &core.TransportSocket_TypedConfig{TypedConfig: b.pack(context)}
	return socket
}

// Every authorized HTTP stream receives a distinct hashable upstream key. Once
// sharing carries the authorization payload to the tunnel, but not to the proxy.
func (b *resourceBuilder) nativeProxyIsolationFilter() *hcm.HttpFilter {
	return httpFilter("agentio.proxy.isolation", b.pack(&state.Config{OnRequestHeaders: []*common.FilterStateValue{
		{
			Key:                &common.FilterStateValue_ObjectKey{ObjectKey: "agentio.proxy.isolation"},
			FactoryKey:         "envoy.hashable_string",
			ReadOnly:           true,
			SkipIfEmpty:        true,
			SharedWithUpstream: common.FilterStateValue_ONCE,
			Value: &common.FilterStateValue_FormatString{
				FormatString: formatString("%DYNAMIC_METADATA(agentio.proxy:isolation)%"),
			},
		},
	}}))
}

func (b *resourceBuilder) nativeTunnelCluster(settings *configv1.UpstreamTlsSettings) *cluster.Cluster {
	c := b.buildInternalCluster(NativeProxyTunnel)
	socket := b.buildTLSOriginateCluster(NativeProxyTunnel, settings).TransportSocket
	c.TransportSocket = &core.TransportSocket{
		Name: "envoy.transport_sockets.internal_upstream",
		ConfigType: &core.TransportSocket_TypedConfig{
			TypedConfig: b.pack(&internal.InternalUpstreamTransport{TransportSocket: socket}),
		},
	}
	c.TypedExtensionProtocolOptions = map[string]*anypb.Any{
		httpProtocolOptionsType: b.pack(&upstream.HttpProtocolOptions{
			CommonHttpProtocolOptions: &core.HttpProtocolOptions{MaxRequestsPerConnection: wrapperspb.UInt32(1)},
			UpstreamProtocolOptions: &upstream.HttpProtocolOptions_ExplicitHttpConfig_{
				ExplicitHttpConfig: &upstream.HttpProtocolOptions_ExplicitHttpConfig{
					ProtocolConfig: &upstream.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{
						HttpProtocolOptions: &core.Http1ProtocolOptions{EnableTrailers: true},
					},
				},
			},
		}),
	}
	return c
}

func (b *resourceBuilder) nativeProxyNetworkFilters(
	sni bool,
	settings *configv1.UpstreamTlsSettings,
	tcpProxy *tcp.TcpProxy,
) []*listener.Filter {
	denied := make([]any, 0)
	for _, cidr := range b.egressAuthorization.EffectiveDeniedCIDRs() {
		denied = append(denied, cidr)
	}
	tlsConfig := any(nil)
	if settings.GetMinProtocolVersion() != 0 || settings.GetMaxProtocolVersion() != 0 ||
		len(settings.GetCipherSuites()) != 0 {
		suites := make([]any, 0)
		for _, suite := range settings.GetCipherSuites() {
			suites = append(suites, suite)
		}
		tlsConfig = map[string]any{
			"min_protocol_version": int32(settings.GetMinProtocolVersion()),
			"max_protocol_version": int32(settings.GetMaxProtocolVersion()),
			"cipher_suites":        suites,
		}
	}
	gate := networkFilter("agentio.native_proxy", b.pack(&udpa.TypedStruct{
		TypeUrl: "type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter",
		Value: b.structure(map[string]any{
			"dynamic_module_config": egressModuleConfig(),
			"filter_name":           "envoy_agentio_native_proxy",
			"filter_config": map[string]any{
				"@type": "type.googleapis.com/google.protobuf.Struct",
				"value": map[string]any{
					"sni":          sni,
					"dns":          b.rustDNSSettings(),
					"denied_cidrs": denied,
					"proxy_trust":  b.proxyTrustDigest,
					"origin_trust": b.originTrustDigest,
					"tls":          tlsConfig,
				},
			},
		}),
	}))
	tcpProxy.StatPrefix = NativeProxyTunnel
	tcpProxy.MaxConnectAttempts = wrapperspb.UInt32(1)
	tcpProxy.TunnelingConfig = &tcp.TcpProxy_TunnelingConfig{Hostname: "%FILTER_STATE(envoy.string:PLAIN)%"}
	return []*listener.Filter{gate, networkFilter("envoy.filters.network.tcp_proxy", b.pack(tcpProxy))}
}

func (b *resourceBuilder) nativeTunnelListener(settings *configv1.UpstreamTlsSettings) *listener.Listener {
	return &listener.Listener{
		Name: NativeProxyTunnel,
		ListenerSpecifier: &listener.Listener_InternalListener{
			InternalListener: &listener.Listener_InternalListenerConfig{},
		},
		FilterChains: []*listener.FilterChain{{Filters: b.nativeProxyNetworkFilters(false, settings, &tcp.TcpProxy{
			ClusterSpecifier: &tcp.TcpProxy_Cluster{Cluster: NativeProxyConnectHTTP},
		})}},
	}
}
