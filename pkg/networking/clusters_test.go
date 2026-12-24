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
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpupstreamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/proto"
	"istio.io/istio/pkg/test"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
)

func TestGatewayClustersUseConfiguredConnectTimeoutAndRootCA(t *testing.T) {
	const rootCAPath = "/etc/ssl/custom.pem"
	test.SetForTest(t, &features.GatewayConnectTimeout, 7*time.Second)
	test.SetForTest(t, &features.GatewayRootCAPath, rootCAPath)
	resources, err := Build(Inputs{
		TrustDomain: "cluster.local",
		Gateway:     testGateway(nil),
		GlobalExtProc: &configv1.ExtProcProvider{
			Service: "epe.agentio-system.svc",
			Port:    9002,
		},
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	for _, name := range []string{PassthroughCluster, TLSConnectOriginate} {
		if got := clusters[name].GetConnectTimeout().AsDuration(); got != 7*time.Second {
			t.Errorf("cluster %s connect timeout = %s, want 7s", name, got)
		}
	}
	for _, name := range []string{MainInternal, MainForward, ExtProcCluster} {
		if got := clusters[name].GetConnectTimeout().AsDuration(); got != 10*time.Second {
			t.Errorf("cluster %s connect timeout = %s, want owned 10s", name, got)
		}
	}

	tlsContext := &tlsv3.UpstreamTlsContext{}
	if err := clusters[TLSConnectOriginate].GetTransportSocket().GetTypedConfig().UnmarshalTo(tlsContext); err != nil {
		t.Fatalf("unmarshal TLS origination context: %v", err)
	}
	if got := tlsContext.GetCommonTlsContext().GetValidationContext().GetTrustedCa().GetFilename(); got != rootCAPath {
		t.Fatalf("TLS origination root CA = %q, want %q", got, rootCAPath)
	}
}

func TestGatewayProxyTCPUserTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{time.Minute, 1500 * time.Millisecond, 0} {
		t.Run(timeout.String(), func(t *testing.T) {
			test.SetForTest(t, &features.GatewayProxyTCPUserTimeout, timeout)
			resources, err := Build(Inputs{
				TrustDomain: "cluster.local",
				Gateway:     testGateway(nil),
			})
			if err != nil {
				t.Fatal(err)
			}
			clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster {
				return new(clusterv3.Cluster)
			})
			for _, name := range []string{UpstreamProxyHTTP, UpstreamProxyHTTPS, UpstreamProxyTunnel, PassthroughCluster} {
				options := clusters[name].GetUpstreamBindConfig().GetSocketOptions()
				if timeout == 0 || (name != UpstreamProxyHTTP && name != UpstreamProxyHTTPS) {
					if len(options) != 0 {
						t.Errorf("unexpected socket options on %s: %v", name, options)
					}
					continue
				}
				if len(options) != 1 || options[0].GetLevel() != 6 || options[0].GetName() != 18 ||
					options[0].GetState() != corev3.SocketOption_STATE_PREBIND ||
					options[0].GetIntValue() != timeout.Milliseconds() {
					t.Errorf("%s TCP_USER_TIMEOUT = %v, want %dms", name, options, timeout.Milliseconds())
				}
			}
		})
	}
}

func TestGatewayTLSOriginationUsesSharedPublicTrustBundle(t *testing.T) {
	const bundle = "validated public CA bundle from trustPackage"
	// Inline trust must not depend on a gateway-local CA path.
	test.SetForTest(t, &features.GatewayRootCAPath, "unused-relative-path")
	resources, err := Build(Inputs{
		TrustDomain:         "cluster.local",
		Gateway:             testGateway(nil),
		UpstreamTrustBundle: bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	clusters := messagesOf(
		t,
		resources,
		model.ClusterType,
		func() *clusterv3.Cluster { return &clusterv3.Cluster{} },
	)
	for _, name := range []string{TLSConnectOriginate, WSSOriginate, TLSProxyOriginate} {
		ctx := &tlsv3.UpstreamTlsContext{}
		if err := clusters[name].GetTransportSocket().GetTypedConfig().UnmarshalTo(ctx); err != nil {
			t.Fatal(err)
		}
		ca := ctx.GetCommonTlsContext().GetValidationContext().GetTrustedCa()
		if ca.GetInlineString() != bundle || ca.GetFilename() != "" {
			t.Fatalf("cluster=%s trusted CA=%v", name, ca)
		}
	}
}

func TestGatewayTLSOriginationUsesDefaultSessionCache(t *testing.T) {
	resources, err := Build(Inputs{
		TrustDomain: "cluster.local",
		Gateway:     testGateway(nil),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	for _, name := range []string{TLSConnectOriginate, WSSOriginate, TLSProxyOriginate} {
		t.Run(name, func(t *testing.T) {
			cluster := clusters[name]
			context := &tlsv3.UpstreamTlsContext{}
			if err := cluster.GetTransportSocket().GetTypedConfig().UnmarshalTo(context); err != nil {
				t.Fatalf("decode TLS context: %v", err)
			}
			// An absent wrapper enables Envoy's default session cache.
			if keys := context.GetMaxSessionKeys(); keys != nil {
				t.Fatalf("max session keys = %v, want Envoy's default SNI-scoped session cache", keys)
			}
			if got := context.GetCommonTlsContext().
				GetValidationContext().
				GetTrustedCa().
				GetFilename(); got != features.ResolveGatewayRootCAPath() {
				t.Fatalf("trusted CA = %q, want configured roots", got)
			}
			if name == TLSConnectOriginate || name == WSSOriginate {
				options := &httpupstreamv3.HttpProtocolOptions{}
				if err := cluster.GetTypedExtensionProtocolOptions()[httpProtocolOptionsType].UnmarshalTo(
					options,
				); err != nil {
					t.Fatalf("decode HTTP options: %v", err)
				}
				if !options.GetUpstreamHttpProtocolOptions().GetAutoSni() ||
					!options.GetUpstreamHttpProtocolOptions().GetAutoSanValidation() {
					t.Fatal("TLS origination must retain automatic SNI and SAN validation")
				}
			}
		})
	}
}

func TestGatewayClustersUseAgentioStatsAndCircuitBreakers(t *testing.T) {
	resources, err := Build(Inputs{
		TrustDomain: "cluster.local",
		Gateway:     testGateway(nil),
		GlobalExtProc: &configv1.ExtProcProvider{
			Service: "epe.agentio-system.svc",
			Port:    9002,
		},
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	for _, name := range []string{
		MainInternal, MainForward, PassthroughCluster,
		TLSConnectOriginate, TLSProxyOriginate, ExtProcCluster,
	} {
		cluster := clusters[name]
		if got, want := cluster.GetAltStatName(), name+";"; got != want {
			t.Errorf("cluster %s alt stat name = %q, want %q", name, got, want)
		}
		thresholds := cluster.GetCircuitBreakers().GetThresholds()
		if len(thresholds) != 1 {
			t.Errorf("cluster %s circuit breaker thresholds = %d, want 1", name, len(thresholds))
			continue
		}
		if thresholds[0].GetTrackRemaining() {
			t.Errorf("cluster %s enables track_remaining; Agentio does not", name)
		}
	}
}

func TestGatewayClustersUseAgentioDownstreamIdleTimeout(t *testing.T) {
	resources, err := Build(Inputs{
		TrustDomain: "cluster.local",
		Gateway:     testGateway(nil),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	for _, name := range []string{MainInternal, MainForward, PassthroughCluster, TLSProxyOriginate} {
		protocol := &httpupstreamv3.HttpProtocolOptions{}
		if err := clusters[name].GetTypedExtensionProtocolOptions()[httpProtocolOptionsType].UnmarshalTo(
			protocol,
		); err != nil {
			t.Fatalf("unmarshal cluster %s HTTP protocol options: %v", name, err)
		}
		if got := protocol.GetCommonHttpProtocolOptions().GetIdleTimeout().AsDuration(); got != 5*time.Minute {
			t.Errorf("cluster %s downstream HTTP idle timeout = %s, want 5m", name, got)
		}
	}
}

func TestGatewayUpstreamTLS(t *testing.T) {
	defaults := []string{
		"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
		"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
		"ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
		"AES128-GCM-SHA256", "AES256-GCM-SHA384",
	}
	replacement := []string{"AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"}
	for _, tc := range []struct {
		name     string
		settings *configv1.UpstreamTlsSettings
		min, max tlsv3.TlsParameters_TlsProtocol
		ciphers  []string
	}{
		{"omitted", nil, tlsv3.TlsParameters_TLSv1_2, tlsv3.TlsParameters_TLSv1_3, defaults},
		{"empty settings", &configv1.UpstreamTlsSettings{}, tlsv3.TlsParameters_TLSv1_2, tlsv3.TlsParameters_TLSv1_3, defaults},
		{"empty cipher list", &configv1.UpstreamTlsSettings{CipherSuites: []string{}}, tlsv3.TlsParameters_TLSv1_2, tlsv3.TlsParameters_TLSv1_3, defaults},
		{"TLS 1.2 only", &configv1.UpstreamTlsSettings{MaxProtocolVersion: configv1.UpstreamTlsSettings_TLSV1_2}, tlsv3.TlsParameters_TLSv1_2, tlsv3.TlsParameters_TLSv1_2, defaults},
		{"TLS 1.3 only", &configv1.UpstreamTlsSettings{MinProtocolVersion: configv1.UpstreamTlsSettings_TLSV1_3}, tlsv3.TlsParameters_TLSv1_3, tlsv3.TlsParameters_TLSv1_3, defaults},
		{"replace ciphers in order", &configv1.UpstreamTlsSettings{CipherSuites: replacement}, tlsv3.TlsParameters_TLSv1_2, tlsv3.TlsParameters_TLSv1_3, replacement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway := testGateway(&configv1.EgressGateway{
				Tls: &configv1.GatewayTlsSettings{
					Origination: tc.settings,
				},
			})
			before := proto.Clone(gateway.Config)
			for _, selected := range []bool{true, false} {
				current := gateway
				if !selected {
					current = testGateway(nil)
					current.Name = "other"
				}
				resources, err := Build(Inputs{
					TrustDomain: "cluster.local",
					Gateway:     current,
				})
				if err != nil {
					t.Fatal(err)
				}
				minVersion, maxVersion, ciphers := tc.min, tc.max, tc.ciphers
				if !selected {
					minVersion, maxVersion, ciphers = tlsv3.TlsParameters_TLSv1_2, tlsv3.TlsParameters_TLSv1_3, defaults
				}
				clusters := messagesOf(
					t,
					resources,
					model.ClusterType,
					func() *clusterv3.Cluster { return &clusterv3.Cluster{} },
				)
				for _, name := range []string{TLSConnectOriginate, WSSOriginate, TLSProxyOriginate} {
					cluster := clusters[name]
					ctx := &tlsv3.UpstreamTlsContext{}
					if err := cluster.GetTransportSocket().GetTypedConfig().UnmarshalTo(ctx); err != nil {
						t.Fatal(err)
					}
					params := ctx.GetCommonTlsContext().GetTlsParams()
					if params.GetTlsMinimumProtocolVersion() != minVersion ||
						params.GetTlsMaximumProtocolVersion() != maxVersion ||
						!slices.Equal(params.GetCipherSuites(), ciphers) {
						t.Fatalf(
							"gateway %s cluster %s TLS parameters = %v, want %v–%v and %v",
							current.Name,
							name,
							params,
							minVersion,
							maxVersion,
							ciphers,
						)
					}
					if ctx.GetMaxSessionKeys() != nil ||
						ctx.GetCommonTlsContext().
							GetValidationContext().
							GetTrustedCa().
							GetFilename() !=
							features.ResolveGatewayRootCAPath() {
						t.Fatalf("cluster %s lost CA validation or default session cache: %v", name, ctx)
					}
					if name == TLSConnectOriginate || name == WSSOriginate {
						options := &httpupstreamv3.HttpProtocolOptions{}
						if err := cluster.GetTypedExtensionProtocolOptions()[httpProtocolOptionsType].UnmarshalTo(
							options,
						); err != nil {
							t.Fatal(err)
						}
						if !options.GetUpstreamHttpProtocolOptions().GetAutoSni() ||
							!options.GetUpstreamHttpProtocolOptions().GetAutoSanValidation() {
							t.Fatal("upstream TLS override lost SNI or SAN validation")
						}
					}
				}
			}
			if !proto.Equal(before, gateway.Config) {
				t.Fatal("building TLS resources mutated gateway configuration")
			}
		})
	}
}

func TestGatewayBuildRejectsInvalidUpstreamTLS(t *testing.T) {
	for _, settings := range []*configv1.UpstreamTlsSettings{
		{MinProtocolVersion: configv1.UpstreamTlsSettings_TLSV1_3, MaxProtocolVersion: configv1.UpstreamTlsSettings_TLSV1_2},
		{MinProtocolVersion: configv1.UpstreamTlsSettings_ProtocolVersion(99)},
		{CipherSuites: []string{"ALL"}},
	} {
		_, err := Build(Inputs{
			TrustDomain: "cluster.local",
			Gateway: testGateway(&configv1.EgressGateway{
				Tls: &configv1.GatewayTlsSettings{
					Origination: settings,
				},
			}),
		})
		if err == nil {
			t.Fatalf("Build accepted invalid upstream TLS settings: %v", settings)
		}
	}
}

func TestExtProcBearerTokenIsolation(t *testing.T) {
	const host = "scanner.example.com"
	processor := &configv1.ExtProcProvider{
		Name:    "scanner",
		Service: host,
		Port:    443,
		Tls:     &configv1.ExtProcTLSSettings{Mode: configv1.ExtProcTLSSettings_SIMPLE},
		Authentication: &configv1.ExtProcAuthentication{BearerToken: &configv1.ExtProcBearerToken{
			SecretRef: &configv1.ExtProcSecretKeyRef{Name: "scanner-credentials", Key: "token"},
		}},
	}
	name := AdditionalExtProcName(processor)
	resources, err := Build(Inputs{
		Gateway:             testGateway(nil),
		TrustDomain:         "cluster.local",
		GlobalExtProc:       &configv1.ExtProcProvider{Service: host, Port: 443, Tls: processor.Tls},
		AdditionalExtProcs:  []*configv1.ExtProcProvider{processor},
		ExtProcTLSSecrets:   map[string]ExtProcTLSSecrets{name: {Token: "ext-proc/" + name + "/token"}},
		UpstreamTrustBundle: "test roots",
	})
	if err != nil {
		t.Fatal(err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return new(clusterv3.Cluster) })
	for clusterName, cluster := range clusters {
		config := cluster.GetTypedExtensionProtocolOptions()[httpProtocolOptionsType]
		if config == nil {
			continue
		}
		options := new(httpupstreamv3.HttpProtocolOptions)
		if err := config.UnmarshalTo(options); err != nil {
			t.Fatal(err)
		}
		for _, filter := range options.GetHttpFilters() {
			if filter.Name == "envoy.filters.http.credential_injector" && clusterName != name {
				t.Fatalf("credential injector leaked to %s", clusterName)
			}
		}
	}
	context := new(tlsv3.UpstreamTlsContext)
	if err := clusters[name].GetTransportSocket().GetTypedConfig().UnmarshalTo(context); err != nil {
		t.Fatal(err)
	}
	validation := context.GetCommonTlsContext().GetValidationContext()
	if context.GetSni() != host || validation.GetTrustedCa().GetInlineString() != "test roots" ||
		validation.GetMatchTypedSubjectAltNames()[0].GetMatcher().GetExact() != host {
		t.Fatal("SIMPLE did not verify the processor's DNS name with upstream trust")
	}
}

func TestExtProcWorkloadMTLS(t *testing.T) {
	const id = "spiffe://cluster.local/ns/system/sa/epe"
	provider := &configv1.ExtProcProvider{
		Service: "epe.system.svc",
		Tls:     &configv1.ExtProcTLSSettings{Mode: configv1.ExtProcTLSSettings_MUTUAL, PeerSpiffeIds: []string{id}},
	}
	resources, err := Build(
		Inputs{
			TrustDomain:   "cluster.local",
			Gateway:       testGateway(nil),
			GlobalExtProc: provider,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	cfg := &tlsv3.UpstreamTlsContext{}
	if err := clusters[ExtProcCluster].GetTransportSocket().GetTypedConfig().UnmarshalTo(cfg); err != nil {
		t.Fatal(err)
	}
	if keys := cfg.GetMaxSessionKeys(); keys == nil || keys.GetValue() != 0 {
		t.Fatalf("EPE mTLS must disable session resumption across trust rotations, got %v", keys)
	}
	common := cfg.GetCommonTlsContext()
	identity := common.GetTlsCertificateSdsSecretConfigs()
	trust := common.GetCombinedValidationContext()
	if len(identity) != 1 || identity[0].GetName() != "default" ||
		trust.GetValidationContextSdsSecretConfig().GetName() != "ROOTCA" {
		t.Fatalf("unexpected SDS secrets: %v", common)
	}
	for _, secret := range []*tlsv3.SdsSecretConfig{identity[0], trust.GetValidationContextSdsSecretConfig()} {
		services := secret.GetSdsConfig().GetApiConfigSource().GetGrpcServices()
		if len(services) != 1 || services[0].GetEnvoyGrpc().GetClusterName() != "sds-grpc" {
			t.Fatalf("unexpected SDS source: %v", secret)
		}
	}
	peers := trust.GetDefaultValidationContext().GetMatchTypedSubjectAltNames()
	if len(peers) != 1 || peers[0].GetSanType() != tlsv3.SubjectAltNameMatcher_URI ||
		peers[0].GetMatcher().GetExact() != id {
		t.Fatalf("unexpected peer validation: %v", peers)
	}
	if len(common.AlpnProtocols) != 1 || common.AlpnProtocols[0] != "h2" {
		t.Fatal("ext_proc requires h2 ALPN")
	}
	provider.Tls.PeerSpiffeIds = nil
	if _, err := Build(Inputs{Gateway: testGateway(nil), GlobalExtProc: provider}); err == nil {
		t.Fatal("accepted mTLS without a server identity")
	}
}
