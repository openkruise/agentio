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
	"fmt"
	"math"
	"slices"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	injectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/credential_injector/v3"
	codecv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/upstream_codec/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	genericv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/injected_credentials/generic/v3"
	internalupstreamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	rawbufferv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/raw_buffer/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpupstreamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"istio.io/istio/pkg/util/sets"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
)

// TypedExtensionProtocolOptions is keyed by the fully qualified message name,
// not an Any type URL; Envoy rejects the wrong key form.
const httpProtocolOptionsType = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"

// upstreamHTTPIdleTimeout applies to both HTTP/1 and HTTP/2 gateway upstreams.
const upstreamHTTPIdleTimeout = 5 * time.Minute

var proxyHTTPProtocolOptions = mustPack(&httpupstreamv3.HttpProtocolOptions{
	CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{
		IdleTimeout: durationpb.New(upstreamHTTPIdleTimeout),
	},
	UpstreamProtocolOptions: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig_{
		ExplicitHttpConfig: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig{
			ProtocolConfig: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{
				HttpProtocolOptions: &corev3.Http1ProtocolOptions{
					SendFullyQualifiedUrl: true,
					EnableTrailers:        true,
				},
			},
		},
	},
})

func (b *resourceBuilder) buildClusters(config effectiveConfig) ([]*clusterv3.Cluster, error) {
	tlsSettings := config.gateway.GetTls().GetOrigination()
	originSocket := b.tlsOriginateSocket(tlsSettings, b.upstreamTrustBundle)
	result := []*clusterv3.Cluster{
		b.buildInternalCluster(MainInternal),
		b.buildInternalCluster(MainForward),
		b.buildPassthroughCluster(PassthroughCluster),
		b.buildHTTPSCluster(TLSConnectOriginate, tlsSettings),
		b.buildHTTPSCluster(WSSOriginate, tlsSettings),
		b.buildTLSOriginateCluster(TLSProxyOriginate, originSocket),
	}
	for _, secure := range []bool{false, true} {
		name := UpstreamProxyHTTP
		if secure {
			name = UpstreamProxyHTTPS
		}
		cluster := b.buildPassthroughCluster(name)
		if timeout := features.GatewayProxyTCPUserTimeout; timeout > 0 {
			// Use the Linux gateway's socket constants regardless of the control plane OS.
			cluster.UpstreamBindConfig = &corev3.BindConfig{
				SocketOptions: []*corev3.SocketOption{{
					Description: "TCP_USER_TIMEOUT",
					Level:       6,  // IPPROTO_TCP
					Name:        18, // TCP_USER_TIMEOUT
					Value:       &corev3.SocketOption_IntValue{IntValue: timeout.Milliseconds()},
					State:       corev3.SocketOption_STATE_PREBIND,
				}},
			}
		}
		cluster.TypedExtensionProtocolOptions = map[string]*anypb.Any{
			httpProtocolOptionsType: proxyHTTPProtocolOptions,
		}
		if secure {
			cluster.TransportSocket = b.tlsOriginateSocket(tlsSettings, b.proxyTrustBundle)
		}
		result = append(result, cluster)
	}
	result = append(result, b.proxyTunnelCluster(originSocket))
	if len(config.gateway.GetTcpPassthrough()) > 0 {
		result = append(result, b.buildInternalCluster(TCPPassthrough))
	}
	passthrough := b.buildPassthroughCluster(TLSPassthrough)
	passthrough.TypedExtensionProtocolOptions = nil
	result = append(result, passthrough)
	if len(config.gateway.GetServiceEntries()) > 0 {
		result = append(result, b.buildTLSOriginateCluster(TLSEndpointOriginate, originSocket))
	}

	cluster := b.buildExtProcCluster(&configv1.ExtProcProvider{Service: "127.0.0.1", Port: 9002}, PorterCluster)
	cluster.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC}
	result = append(result, cluster)
	if config.extProc != nil {
		result = append(result, b.buildExtProcCluster(config.extProc, ExtProcCluster))
	}
	for _, provider := range config.additionalExtProcs {
		result = append(result, b.buildExtProcCluster(provider, AdditionalExtProcName(provider)))
	}
	if config.telemetry != nil {
		names := sets.NewWithLength[string](len(result) + len(config.telemetry.Clusters))
		for _, cluster := range result {
			names.Insert(cluster.Name)
		}
		for _, cluster := range config.telemetry.Clusters {
			if names.Contains(cluster.Name) {
				return nil, fmt.Errorf("Telemetry cluster %q conflicts with an existing Gateway cluster", cluster.Name)
			}
			names.Insert(cluster.Name)
			result = append(result, proto.Clone(cluster).(*clusterv3.Cluster))
		}
	}
	return result, nil
}

func (b *resourceBuilder) buildInternalCluster(name string) *clusterv3.Cluster {
	raw := b.pack(&rawbufferv3.RawBuffer{})
	internal := b.pack(&internalupstreamv3.InternalUpstreamTransport{
		TransportSocket: &corev3.TransportSocket{
			Name:       "raw_buffer",
			ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: raw},
		},
	})
	return &clusterv3.Cluster{
		Name:                 name,
		AltStatName:          delimitedStatsPrefix(name),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC},
		ConnectTimeout:       durationpb.New(10 * time.Second),
		LbPolicy:             clusterv3.Cluster_ROUND_ROBIN,
		CircuitBreakers:      defaultCircuitBreakers(),
		LoadAssignment: &endpointv3.ClusterLoadAssignment{
			ClusterName: name,
			Endpoints: []*endpointv3.LocalityLbEndpoints{
				{
					LbEndpoints: []*endpointv3.LbEndpoint{
						{HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
							Address: internalAddress(name),
						}}},
					},
				},
			},
		},
		TransportSocket: &corev3.TransportSocket{
			Name:       "internal_upstream",
			ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: internal},
		},
		TypedExtensionProtocolOptions: map[string]*anypb.Any{httpProtocolOptionsType: b.downstreamHTTPOptions(false)},
	}
}

func (b *resourceBuilder) buildPassthroughCluster(name string) *clusterv3.Cluster {
	return &clusterv3.Cluster{
		Name:                 name,
		AltStatName:          delimitedStatsPrefix(name),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_ORIGINAL_DST},
		ConnectTimeout:       durationpb.New(features.GatewayConnectTimeout),
		LbPolicy:             clusterv3.Cluster_CLUSTER_PROVIDED,
		CircuitBreakers:      defaultCircuitBreakers(),
		TypedExtensionProtocolOptions: map[string]*anypb.Any{
			httpProtocolOptionsType: b.downstreamHTTPOptions(true),
		},
	}
}

// Filter state supplies the outer TLS destination and certificate identity for
// application CONNECT and non-HTTP payloads.
func (b *resourceBuilder) buildTLSOriginateCluster(
	name string,
	socket *corev3.TransportSocket,
) *clusterv3.Cluster {
	cluster := b.buildPassthroughCluster(name)
	options := b.pack(&httpupstreamv3.HttpProtocolOptions{
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(upstreamHTTPIdleTimeout)},
		UpstreamProtocolOptions: &httpupstreamv3.HttpProtocolOptions_AutoConfig{
			AutoConfig: &httpupstreamv3.HttpProtocolOptions_AutoHttpConfig{
				HttpProtocolOptions:  &corev3.Http1ProtocolOptions{},
				Http2ProtocolOptions: &corev3.Http2ProtocolOptions{},
			},
		},
	})
	cluster.TypedExtensionProtocolOptions = map[string]*anypb.Any{httpProtocolOptionsType: options}
	if name == TLSEndpointOriginate {
		cluster.TypedExtensionProtocolOptions = nil
	}
	cluster.TransportSocket = socket
	return cluster
}

func (b *resourceBuilder) tlsOriginateSocket(
	settings *configv1.UpstreamTlsSettings, trustBundle string,
) *corev3.TransportSocket {
	// Envoy 1.40+ scopes the default upstream session cache by effective SNI.
	tlsConfig := b.pack(&tlsv3.UpstreamTlsContext{
		CommonTlsContext: &tlsv3.CommonTlsContext{
			TlsParams: upstreamTLSParameters(settings),
			ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{
				ValidationContext: &tlsv3.CertificateValidationContext{
					TrustedCa: upstreamTrustedCA(trustBundle),
				},
			},
			// HTTP pools supply ALPN; TCP must not advertise HTTP protocols.
		},
	})
	return &corev3.TransportSocket{
		Name:       "envoy.transport_sockets.tls",
		ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tlsConfig},
	}
}

func (b *resourceBuilder) buildHTTPSCluster(name string, settings *configv1.UpstreamTlsSettings) *clusterv3.Cluster {
	cluster := b.buildPassthroughCluster(name)
	http1 := &corev3.Http1ProtocolOptions{EnableTrailers: true}
	alpn := []string{"h2", "http/1.1"}
	opts := &httpupstreamv3.HttpProtocolOptions{
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(upstreamHTTPIdleTimeout)},
		UpstreamHttpProtocolOptions: &corev3.UpstreamHttpProtocolOptions{
			AutoSni:           true,
			AutoSanValidation: true,
		},
		UpstreamProtocolOptions: &httpupstreamv3.HttpProtocolOptions_AutoConfig{
			AutoConfig: &httpupstreamv3.HttpProtocolOptions_AutoHttpConfig{
				HttpProtocolOptions:  http1,
				Http2ProtocolOptions: &corev3.Http2ProtocolOptions{},
			},
		},
	}
	// Negotiating h2 does not imply support for WebSocket extended CONNECT.
	if name == WSSOriginate {
		alpn = []string{"http/1.1"}
		opts.UpstreamProtocolOptions = &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig_{
			ExplicitHttpConfig: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig{
				ProtocolConfig: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{
					HttpProtocolOptions: http1,
				},
			},
		}
	}
	cluster.TypedExtensionProtocolOptions = map[string]*anypb.Any{httpProtocolOptionsType: b.pack(opts)}
	// Envoy 1.40+ scopes the default upstream session cache by effective SNI.
	tlsConfig := b.pack(&tlsv3.UpstreamTlsContext{
		CommonTlsContext: &tlsv3.CommonTlsContext{
			TlsParams: upstreamTLSParameters(settings),
			ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{
				ValidationContext: &tlsv3.CertificateValidationContext{
					TrustedCa: upstreamTrustedCA(b.upstreamTrustBundle),
				},
			},
			AlpnProtocols: alpn,
		},
	})
	cluster.TransportSocket = &corev3.TransportSocket{
		Name:       "envoy.transport_sockets.tls",
		ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tlsConfig},
	}
	return cluster
}

func upstreamTrustedCA(trustBundle string) *corev3.DataSource {
	if trustBundle != "" {
		return &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: trustBundle}}
	}
	return &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: features.ResolveGatewayRootCAPath()}}
}

func (b *resourceBuilder) buildExtProcCluster(provider *configv1.ExtProcProvider, name string) *clusterv3.Cluster {
	port := provider.GetPort()
	if port == 0 {
		port = 9002
	}
	httpSettings := provider.GetClusterSettings().GetHttp()
	http2 := &corev3.Http2ProtocolOptions{AllowConnect: true}
	if httpSettings.GetMaxConcurrentStreams() > 0 {
		http2.MaxConcurrentStreams = wrapperspb.UInt32(httpSettings.GetMaxConcurrentStreams())
	}
	protocol := &httpupstreamv3.HttpProtocolOptions{
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(upstreamHTTPIdleTimeout)},
		UpstreamProtocolOptions: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig_{
			ExplicitHttpConfig: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig{
				ProtocolConfig: &httpupstreamv3.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{
					Http2ProtocolOptions: http2,
				},
			},
		},
	}
	if httpSettings.GetMaxRequestsPerConnection() > 0 {
		protocol.CommonHttpProtocolOptions.MaxRequestsPerConnection = wrapperspb.UInt32(
			httpSettings.GetMaxRequestsPerConnection(),
		)
	}
	secrets, ready := b.extProcTLSSecrets[name]
	if provider.GetAuthentication() != nil && ready {
		protocol.HttpFilters = b.extProcAuthFilters(secrets.Token)
	}
	cluster := &clusterv3.Cluster{
		Name:                 name,
		AltStatName:          delimitedStatsPrefix(name),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STRICT_DNS},
		ConnectTimeout:       durationpb.New(10 * time.Second),
		LbPolicy:             clusterv3.Cluster_ROUND_ROBIN,
		CircuitBreakers:      defaultCircuitBreakers(),
		OutlierDetection: &clusterv3.OutlierDetection{
			ConsecutiveGatewayFailure:          wrapperspb.UInt32(20),
			EnforcingConsecutiveGatewayFailure: wrapperspb.UInt32(100),
			Interval:                           durationpb.New(10 * time.Second),
			BaseEjectionTime:                   durationpb.New(30 * time.Second),
			MaxEjectionPercent:                 wrapperspb.UInt32(34),
		},
		LoadAssignment: &endpointv3.ClusterLoadAssignment{
			ClusterName: name,
			Endpoints: []*endpointv3.LocalityLbEndpoints{
				{
					LbEndpoints: []*endpointv3.LbEndpoint{
						{HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
							Address: socketAddress(provider.GetService(), port),
						}}},
					},
				},
			},
		},
		TypedExtensionProtocolOptions: map[string]*anypb.Any{httpProtocolOptionsType: b.pack(protocol)},
	}
	if provider.GetServiceRef() != nil {
		cluster.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_EDS}
		cluster.LoadAssignment = nil
		cluster.EdsClusterConfig = &clusterv3.Cluster_EdsClusterConfig{
			ServiceName: name,
			EdsConfig: &corev3.ConfigSource{
				ResourceApiVersion:    corev3.ApiVersion_V3,
				ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}},
			},
		}
	}
	if model.ExtProcUsesSecrets(provider) && !ready {
		// Removing SDS resources alone can leave a cluster using stale credentials.
		cluster.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC}
		cluster.LoadAssignment = &endpointv3.ClusterLoadAssignment{ClusterName: name}
		cluster.EdsClusterConfig = nil
		return cluster
	}
	if provider.GetTls().GetMode() != configv1.ExtProcTLSSettings_DISABLE {
		cluster.TransportSocket = b.extProcTLSSocket(provider, secrets)
	}
	return cluster
}

// Attach the injector to the processor's upstream cluster only. Sandbox requests
// to the same host use separate forwarding clusters.
func (b *resourceBuilder) extProcAuthFilters(token string) []*hcmv3.HttpFilter {
	return []*hcmv3.HttpFilter{
		httpFilter("envoy.filters.http.credential_injector", b.pack(&injectorv3.CredentialInjector{
			Overwrite: true,
			Credential: &corev3.TypedExtensionConfig{
				Name: "envoy.http.injected_credentials.generic",
				TypedConfig: b.pack(&genericv3.Generic{
					Credential:        &tlsv3.SdsSecretConfig{Name: token, SdsConfig: adsConfigSource()},
					HeaderValuePrefix: "Bearer ",
				}),
			},
		})),
		httpFilter("envoy.filters.http.upstream_codec", b.pack(&codecv3.UpstreamCodec{})),
	}
}

func (b *resourceBuilder) extProcTLSSocket(
	provider *configv1.ExtProcProvider, secrets ExtProcTLSSecrets,
) *corev3.TransportSocket {
	settings := provider.GetTls()
	host := model.ExtProcServerName(provider)
	peerIDs := settings.GetServerSpiffeIds()
	common := &tlsv3.CommonTlsContext{
		TlsParams: &tlsv3.TlsParameters{
			TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
			TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
		},
		AlpnProtocols: []string{"h2"},
	}
	var trust *tlsv3.SdsSecretConfig
	if secrets.ValidationContext != "" {
		trust = &tlsv3.SdsSecretConfig{Name: secrets.ValidationContext, SdsConfig: adsConfigSource()}
	}
	if settings.GetMode() == configv1.ExtProcTLSSettings_MUTUAL {
		cert := &tlsv3.SdsSecretConfig{Name: secrets.Certificate, SdsConfig: adsConfigSource()}
		if !model.ExtProcUsesCertificateRefs(settings) {
			cert = &tlsv3.SdsSecretConfig{Name: model.GatewayIdentitySecret, SdsConfig: workloadSDSConfigSource()}
			trust = &tlsv3.SdsSecretConfig{Name: model.GatewayRootSecret, SdsConfig: workloadSDSConfigSource()}
			peerIDs = settings.GetPeerSpiffeIds()
		}
		common.TlsCertificateSdsSecretConfigs = []*tlsv3.SdsSecretConfig{cert}
	}
	var peers []*tlsv3.SubjectAltNameMatcher
	for _, id := range peerIDs {
		peers = append(peers, &tlsv3.SubjectAltNameMatcher{
			SanType: tlsv3.SubjectAltNameMatcher_URI,
			Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: id}},
		})
	}
	if host != "" {
		peers = append(peers, &tlsv3.SubjectAltNameMatcher{
			SanType: tlsv3.SubjectAltNameMatcher_DNS,
			Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: host}},
		})
	}
	validation := &tlsv3.CertificateValidationContext{MatchTypedSubjectAltNames: peers}
	if trust == nil {
		validation.TrustedCa = upstreamTrustedCA(b.upstreamTrustBundle)
		common.ValidationContextType = &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: validation}
	} else {
		common.ValidationContextType = &tlsv3.CommonTlsContext_CombinedValidationContext{
			CombinedValidationContext: &tlsv3.CommonTlsContext_CombinedCertificateValidationContext{
				DefaultValidationContext:         validation,
				ValidationContextSdsSecretConfig: trust,
			},
		}
	}
	return &corev3.TransportSocket{
		Name: "envoy.transport_sockets.tls",
		ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: b.pack(&tlsv3.UpstreamTlsContext{
			Sni: host,
			// Do not reuse authenticated sessions across trust-bundle rotations.
			MaxSessionKeys:   wrapperspb.UInt32(0),
			CommonTlsContext: common,
		})},
	}
}

func defaultCircuitBreakers() *clusterv3.CircuitBreakers {
	max := wrapperspb.UInt32(math.MaxUint32)
	return &clusterv3.CircuitBreakers{Thresholds: []*clusterv3.CircuitBreakers_Thresholds{{
		MaxRetries:         max,
		MaxRequests:        wrapperspb.UInt32(math.MaxUint32),
		MaxConnections:     wrapperspb.UInt32(math.MaxUint32),
		MaxPendingRequests: wrapperspb.UInt32(math.MaxUint32),
	}}}
}

func (b *resourceBuilder) downstreamHTTPOptions(enableTrailers bool) *anypb.Any {
	value := b.pack(&httpupstreamv3.HttpProtocolOptions{
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(upstreamHTTPIdleTimeout)},
		UpstreamProtocolOptions: &httpupstreamv3.HttpProtocolOptions_UseDownstreamProtocolConfig{
			UseDownstreamProtocolConfig: &httpupstreamv3.HttpProtocolOptions_UseDownstreamHttpConfig{
				HttpProtocolOptions:  &corev3.Http1ProtocolOptions{EnableTrailers: enableTrailers},
				Http2ProtocolOptions: &corev3.Http2ProtocolOptions{},
			},
		},
	})
	return value
}

func delimitedStatsPrefix(name string) string {
	return name + ";"
}

func internalAddress(name string) *corev3.Address {
	return &corev3.Address{
		Address: &corev3.Address_EnvoyInternalAddress{EnvoyInternalAddress: &corev3.EnvoyInternalAddress{
			AddressNameSpecifier: &corev3.EnvoyInternalAddress_ServerListenerName{ServerListenerName: name},
		}},
	}
}

func socketAddress(address string, port uint32) *corev3.Address {
	return &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
		Address:       address,
		Protocol:      corev3.SocketAddress_TCP,
		PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port},
	}}}
}

// upstreamTLSParameters explicitly enables TLS 1.3 for upstream clients.
// Keep ECDHE suites first, with RSA-GCM for older public servers that do not
// support ECDHE. RSA key exchange does not provide forward secrecy. This cipher
// list applies only to TLS 1.2; Envoy manages TLS 1.3 cipher suites separately.
func upstreamTLSParameters(settings *configv1.UpstreamTlsSettings) *tlsv3.TlsParameters {
	params := &tlsv3.TlsParameters{
		TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2,
		TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3,
		CipherSuites:              slices.Clone(settings.GetCipherSuites()),
	}
	if len(params.CipherSuites) == 0 {
		params.CipherSuites = []string{
			"ECDHE-ECDSA-AES128-GCM-SHA256",
			"ECDHE-RSA-AES128-GCM-SHA256",
			"ECDHE-ECDSA-AES256-GCM-SHA384",
			"ECDHE-RSA-AES256-GCM-SHA384",
			"ECDHE-ECDSA-CHACHA20-POLY1305",
			"ECDHE-RSA-CHACHA20-POLY1305",
			"AES128-GCM-SHA256",
			"AES256-GCM-SHA384",
		}
	}
	switch settings.GetMinProtocolVersion() {
	case configv1.UpstreamTlsSettings_TLSV1_2:
		params.TlsMinimumProtocolVersion = tlsv3.TlsParameters_TLSv1_2
	case configv1.UpstreamTlsSettings_TLSV1_3:
		params.TlsMinimumProtocolVersion = tlsv3.TlsParameters_TLSv1_3
	}
	switch settings.GetMaxProtocolVersion() {
	case configv1.UpstreamTlsSettings_TLSV1_2:
		params.TlsMaximumProtocolVersion = tlsv3.TlsParameters_TLSv1_2
	case configv1.UpstreamTlsSettings_TLSV1_3:
		params.TlsMaximumProtocolVersion = tlsv3.TlsParameters_TLSv1_3
	}
	return params
}
