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
	"strings"

	accesslog "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	common "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	state "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	networkstate "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	tcp "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	internal "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	upstream "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
)

// Upstream proxy listener, cluster, and filter-chain names.
const (
	UpstreamProxyTunnel = "agentio.proxy.tunnel"
	ProxyTLSChain       = "proxy-tls"
)

const proxyUpstreamStateFilterName = "agentio.proxy.upstream_state"

var proxyUpstreamStateFilter = httpFilter(proxyUpstreamStateFilterName, mustPack(&state.Config{}))

type proxyStateField struct {
	source  string
	relayTo string // Empty when the shared key is consumed directly by tcp_proxy.
	format  string
}

var proxyTLSIdentity = []proxyStateField{
	{"agentio.proxy.expected_san", upstreamSubjectAltNamesKey, "%DYNAMIC_METADATA(agentio.proxy:server_name)%"},
	{"agentio.proxy.sni", upstreamServerNameKey, "%DYNAMIC_METADATA(agentio.proxy:sni)%"},
}

var proxyTunnelState = append([]proxyStateField{
	{model.FilterStateProxyConnectAuthority, "", "%DYNAMIC_METADATA(agentio.proxy:origin_authority)%"},
	{
		model.FilterStateProxyDialAddress,
		"envoy.network.transport_socket.original_dst_address",
		"%FILTER_STATE(envoy.network.transport_socket.original_dst_address:PLAIN)%",
	},
	{"envoy.tcp_proxy.cluster", "", "agentio.proxy.%DYNAMIC_METADATA(agentio.proxy:scheme)%"},
}, proxyTLSIdentity...)

var proxyTunnelRequestState = func() *anypb.Any {
	cfg := &state.Config{}
	keyFields := make([]string, 0, len(proxyTunnelState))
	for _, field := range proxyTunnelState {
		keyFields = append(keyFields, field.format)
		factory := ""
		if field.relayTo != "" || field.source == model.FilterStateProxyConnectAuthority {
			factory = "envoy.string"
		}
		cfg.OnRequestHeaders = append(cfg.OnRequestHeaders, &common.FilterStateValue{
			Key:                &common.FilterStateValue_ObjectKey{ObjectKey: field.source},
			FactoryKey:         factory,
			SkipIfEmpty:        true,
			SharedWithUpstream: common.FilterStateValue_ONCE,
			Value:              &common.FilterStateValue_FormatString{FormatString: formatString(field.format)},
		})
	}
	// Envoy hashes shared objects in map iteration order. One ordered key
	// lets requests with the same CONNECT parameters reuse their tunnel.
	cfg.OnRequestHeaders = append(cfg.OnRequestHeaders, &common.FilterStateValue{
		Key:                &common.FilterStateValue_ObjectKey{ObjectKey: "agentio.proxy.tunnel_key"},
		FactoryKey:         "envoy.hashable_string",
		SharedWithUpstream: common.FilterStateValue_ONCE,
		Value: &common.FilterStateValue_FormatString{
			FormatString: formatString(strings.Join(keyFields, "\n")),
		},
	})
	return mustPack(cfg)
}()

// The origin is plaintext. The TLS peer on this route is the proxy.
var proxyHTTPSRequestState = func() *anypb.Any {
	cfg := &state.Config{}
	for _, field := range proxyTLSIdentity {
		cfg.OnRequestHeaders = append(cfg.OnRequestHeaders, &common.FilterStateValue{
			Key:   &common.FilterStateValue_ObjectKey{ObjectKey: field.relayTo},
			Value: &common.FilterStateValue_FormatString{FormatString: formatString(field.format)},
		})
	}
	return mustPack(cfg)
}()

func (b *resourceBuilder) proxyTunnelCluster(originSocket *core.TransportSocket) *cluster.Cluster {
	c := b.buildInternalCluster(UpstreamProxyTunnel)
	c.ConnectTimeout = durationpb.New(features.GatewayConnectTimeout)
	c.TransportSocket = &core.TransportSocket{
		Name: "envoy.transport_sockets.internal_upstream",
		ConfigType: &core.TransportSocket_TypedConfig{
			TypedConfig: b.pack(&internal.InternalUpstreamTransport{TransportSocket: originSocket}),
		},
	}
	c.TypedExtensionProtocolOptions = map[string]*anypb.Any{
		httpProtocolOptionsType: b.pack(&upstream.HttpProtocolOptions{
			CommonHttpProtocolOptions: &core.HttpProtocolOptions{
				IdleTimeout: durationpb.New(upstreamHTTPIdleTimeout),
			},
			UpstreamHttpProtocolOptions: &core.UpstreamHttpProtocolOptions{AutoSni: true, AutoSanValidation: true},
			UpstreamProtocolOptions: &upstream.HttpProtocolOptions_AutoConfig{
				AutoConfig: &upstream.HttpProtocolOptions_AutoHttpConfig{
					HttpProtocolOptions: &core.Http1ProtocolOptions{EnableTrailers: true},
				},
			},
		}),
	}
	return c
}

func (b *resourceBuilder) proxyTCPFilter(tcpProxy *tcp.TcpProxy) *listener.Filter {
	tcpProxy.TunnelingConfig = &tcp.TcpProxy_TunnelingConfig{
		Hostname: "%FILTER_STATE(" + model.FilterStateProxyConnectAuthority + ":PLAIN)%",
	}
	return networkFilter("envoy.filters.network.tcp_proxy", b.pack(tcpProxy))
}

func (b *resourceBuilder) proxyTunnelListener(accessLogs []*accesslog.AccessLog) *listener.Listener {
	values := make([]*common.FilterStateValue, 0, len(proxyTunnelState))
	for _, field := range proxyTunnelState {
		if field.relayTo == "" {
			continue
		}
		values = append(values, &common.FilterStateValue{
			Key:         &common.FilterStateValue_ObjectKey{ObjectKey: field.relayTo},
			SkipIfEmpty: true,
			Value: &common.FilterStateValue_FormatString{
				FormatString: formatString("%FILTER_STATE(" + field.source + ":PLAIN)%"),
			},
		})
	}
	return &listener.Listener{
		Name: UpstreamProxyTunnel,
		ListenerSpecifier: &listener.Listener_InternalListener{
			InternalListener: &listener.Listener_InternalListenerConfig{},
		},
		FilterChains: []*listener.FilterChain{{Filters: []*listener.Filter{
			networkFilter(
				"envoy.filters.network.set_filter_state",
				b.pack(&networkstate.Config{OnNewConnection: values}),
			),
			b.proxyTCPFilter(&tcp.TcpProxy{
				StatPrefix:       UpstreamProxyTunnel,
				ClusterSpecifier: &tcp.TcpProxy_Cluster{Cluster: UpstreamProxyHTTP},
				IdleTimeout:      durationpb.New(0), // The HTTP stream owns the idle timeout.
				// A pooled tunnel has one TCP lifetime across all HTTP requests that use it.
				AccessLog: accessLogs,
			}),
		}}},
	}
}
