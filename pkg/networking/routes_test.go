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

	configv1 "github.com/openkruise/agentio/api/config/v1"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	previousprioritiesv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/retry/priority/previous_priorities/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	networkingv1alpha3 "istio.io/api/networking/v1alpha3"

	"github.com/openkruise/agentio/pkg/model"
)

// ordinaryRoutes returns the CONNECT and default forwarding routes.
func ordinaryRoutes(host *routev3.VirtualHost) []*routev3.Route {
	result := make([]*routev3.Route, 0, len(host.Routes))
	for _, r := range host.Routes {
		switch r.GetRoute().GetCluster() {
		case UpstreamProxyHTTP, UpstreamProxyHTTPS, UpstreamProxyTunnel, WSSOriginate:
			continue
		}
		if r.GetName() != "invalid-proxy" {
			result = append(result, r)
		}
	}
	return result
}

func TestProxyRoutesPreserveHostAndFallbackTimeouts(t *testing.T) {
	gateway := testGateway(&configv1.EgressGateway{
		Http: &configv1.GatewayHttpSettings{
			Routing: &configv1.HttpRoutingSettings{
				Fallback: &configv1.HttpRouteSettings{Timeout: durationpb.New(time.Second)},
				HostOverrides: []*configv1.HttpRouteOverride{
					{
						Hosts:    []string{"override.example"},
						Settings: &configv1.HttpRouteSettings{Timeout: durationpb.New(2 * time.Second)},
					},
					{
						Hosts:    []string{"disabled.example"},
						Settings: &configv1.HttpRouteSettings{Timeout: durationpb.New(0)},
					},
					{Hosts: []string{"default.example"}},
				},
			},
		},
	})
	resources, err := Build(
		Inputs{
			TrustDomain:         "cluster.local",
			Gateway:             gateway,
			UpstreamTrustBundle: "origin trust",
			ProxyTrustBundle:    "proxy trust",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *routev3.RouteConfiguration { return new(routev3.RouteConfiguration) },
	)
	for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		for _, host := range routes[name].GetVirtualHosts() {
			proxy := host.Routes[0].GetRoute()
			direct := host.Routes[len(host.Routes)-1].GetRoute()
			//nolint:staticcheck // Verify compatibility with the existing gRPC route options.
			if !proto.Equal(proxy.GetTimeout(), direct.GetTimeout()) ||
				!proto.Equal(proxy.GetMaxGrpcTimeout(), direct.GetMaxGrpcTimeout()) ||
				!proto.Equal(proxy.GetMaxStreamDuration(), direct.GetMaxStreamDuration()) ||
				proxy.GetRetryPolicy() != nil {
				t.Errorf(
					"%s %s proxy settings differ from the ordinary route: %v vs. %v",
					name,
					host.Name,
					proxy,
					direct,
				)
			}
		}
	}
}

func TestGatewayRouteOverridesUseOneWildcardAndIgnoreRequestPort(t *testing.T) {
	resources, err := Build(Inputs{
		TrustDomain: "cluster.local",
		Gateway: testGateway(&configv1.EgressGateway{
			Http: &configv1.GatewayHttpSettings{
				Routing: &configv1.HttpRoutingSettings{
					Fallback: &configv1.HttpRouteSettings{Timeout: durationpb.New(time.Second)},
					HostOverrides: []*configv1.HttpRouteOverride{
						{
							Hosts:    []string{"*", "api.example.com"},
							Settings: &configv1.HttpRouteSettings{Timeout: durationpb.New(2 * time.Second)},
						},
						{
							Hosts:    []string{"*.example.org"},
							Settings: &configv1.HttpRouteSettings{Timeout: durationpb.New(3 * time.Second)},
						},
					},
				},
			},
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} },
	)
	for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		rc := routes[name]
		if !rc.GetIgnorePortInHostMatching() {
			t.Fatalf("%s must match api.example.com:8443 and api.example.com identically", name)
		}
		seen := map[string]bool{}
		for _, vh := range rc.GetVirtualHosts() {
			forward := ordinaryRoutes(vh)[1]
			wantCluster := name
			if name == HTTPForwardProxy {
				wantCluster = PassthroughCluster
			}
			if forward.GetRoute().GetCluster() != wantCluster || forward.GetDecorator().GetOperation() != name {
				t.Fatalf("%s must use %s without changing its trace operation", name, wantCluster)
			}
			for _, domain := range vh.GetDomains() {
				if seen[domain] {
					t.Fatalf("duplicate virtual-host domain %q", domain)
				}
				seen[domain] = true
				want := 2 * time.Second
				if domain == "*.example.org" {
					want = 3 * time.Second
				}
				if got := ordinaryRoutes(vh)[1].GetRoute().GetTimeout().AsDuration(); got != want {
					t.Fatalf("domain %s timeout = %v, want %v", domain, got, want)
				}
			}
		}
		if len(seen) != 3 || !seen["*"] || !seen["api.example.com"] || !seen["*.example.org"] {
			t.Fatalf("unexpected domains: %v", seen)
		}
	}
}

func TestGatewayRoutesUseSupportedAgentioRetries(t *testing.T) {
	resources, err := Build(Inputs{
		TrustDomain: "cluster.local",
		Gateway: testGateway(&configv1.EgressGateway{
			Http: &configv1.GatewayHttpSettings{
				Routing: &configv1.HttpRoutingSettings{
					Fallback: &configv1.HttpRouteSettings{Timeout: durationpb.New(12 * time.Second)},
					HostOverrides: []*configv1.HttpRouteOverride{{
						Hosts: []string{"api.example.com"},
						Settings: &configv1.HttpRouteSettings{
							Retries: &networkingv1alpha3.HTTPRetry{
								Attempts: 3,
								RetryOn:  "connect-failure,refused-stream",
							},
						},
					}},
				},
			},
		}),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} },
	)
	for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		config := routes[name]
		configured := ordinaryRoutes(config.GetVirtualHosts()[0])[1]
		if got := configured.GetRoute().GetTimeout().AsDuration(); got != 0 {
			t.Errorf("route %s host override inherited fallback timeout: %s", name, got)
		}
		retry := configured.GetRoute().GetRetryPolicy()
		if retry.GetHostSelectionRetryMaxAttempts() != 5 || len(retry.GetRetryHostPredicate()) != 1 ||
			retry.GetRetryHostPredicate()[0].GetName() != "envoy.retry_host_predicates.previous_hosts" {
			t.Errorf("route %s configured retry host selection = %+v", name, retry)
		}
		fallback := ordinaryRoutes(config.GetVirtualHosts()[1])[1]
		if got := fallback.GetRoute().GetTimeout().AsDuration(); got != 12*time.Second {
			t.Errorf("route %s fallback timeout = %s, want 12s", name, got)
		}
		if retry := fallback.GetRoute().
			GetRetryPolicy(); retry.GetRetryOn() != "reset-before-request" ||
			retry.GetNumRetries().GetValue() != 2 {
			t.Errorf("route %s default retry = %+v", name, retry)
		}
	}
}

func TestExtProcPreservesHTTP1RetryBufferLimit(t *testing.T) {
	patch, err := model.NewGatewayPatch(model.GatewayPatchMetadata{
		Namespace: "agentio-system", Name: "headers", Source: "agentio-system/config-source",
	}, 0, []string{"agentio-system/egress"}, []model.EnvoyPatch{{
		Operation: model.PatchMerge,
		Target: model.HTTPRoutePatch{
			Match: &model.RouteConfigurationMatch{
				VirtualHost: &model.VirtualHostMatch{Route: &model.RouteMatch{Name: "default"}},
			},
			Value: &routev3.Route{RequestHeadersToRemove: []string{"x-internal"}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	resources, err := Build(Inputs{
		TrustDomain:    "cluster.local",
		Gateway:        testGateway(nil),
		GlobalExtProc:  &configv1.ExtProcProvider{Service: "epe.demo.svc"},
		GatewayPatches: []model.GatewayPatch{patch},
	})
	if err != nil {
		t.Fatal(err)
	}
	routes := messagesOf(t, resources, model.RouteType, func() *routev3.RouteConfiguration {
		return &routev3.RouteConfiguration{}
	})
	for _, name := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		host := routes[name].VirtualHosts[0]
		forward := ordinaryRoutes(host)
		if len(forward) != 3 || forward[0].Name != "sandbox-connect" {
			t.Fatalf("%s: expected CONNECT, HTTP/1 retry and original forwarding routes: %v", name, forward)
		}
		retry, original := forward[1], forward[2]
		if host.GetRequestBodyBufferLimit().GetValue() != 8<<20 || original.RequestBodyBufferLimit != nil ||
			retry.GetRequestBodyBufferLimit().GetValue() != 1<<20 {
			t.Fatalf("%s: expected 8 MiB for inspection and 1 MiB for HTTP/1 retries", name)
		}
		match := retry.Match.FilterState
		if len(match) != 1 || match[0].Key != retryProtocolKey || match[0].GetStringMatch().GetPrefix() != "HTTP/1." {
			t.Fatalf("%s: retry route must only apply on HTTP/1 rematch: %v", name, match)
		}
		retry.Match.FilterState = nil
		retry.RequestBodyBufferLimit = nil
		if !proto.Equal(retry, original) || !slices.Equal(retry.RequestHeadersToRemove, []string{"x-internal"}) ||
			retry.GetRoute().GetRetryPolicy().GetRetryOn() != "reset-before-request" {
			t.Fatalf("%s: lost route patch or retry policy: %v vs %v", name, retry, original)
		}
	}
}

func TestForwardRouteConvertsSupportedAgentioRetryFields(t *testing.T) {
	tests := []struct {
		name              string
		retries           *networkingv1alpha3.HTTPRetry
		wantNil           bool
		wantRetryOn       string
		wantCodes         []uint32
		wantPreviousHosts bool
		wantRemote        bool
	}{
		{
			name: "numeric status and spaces",
			retries: &networkingv1alpha3.HTTPRetry{
				Attempts: 2,
				RetryOn:  " 5xx, 404, , 503,connect-failure ",
			},
			wantRetryOn:       "5xx,connect-failure,retriable-status-codes",
			wantCodes:         []uint32{404, 503},
			wantPreviousHosts: true,
		},
		{
			name:              "remote localities",
			retries:           &networkingv1alpha3.HTTPRetry{Attempts: 2, RetryRemoteLocalities: wrapperspb.Bool(true)},
			wantRetryOn:       "connect-failure,refused-stream,unavailable,cancelled,retriable-status-codes",
			wantPreviousHosts: true,
			wantRemote:        true,
		},
		{name: "attempts disabled", retries: &networkingv1alpha3.HTTPRetry{Attempts: 0}, wantNil: true},
		{
			name: "ignore previous hosts enabled",
			retries: &networkingv1alpha3.HTTPRetry{
				Attempts:                 2,
				RetryIgnorePreviousHosts: wrapperspb.Bool(true),
			},
			wantRetryOn:       "connect-failure,refused-stream,unavailable,cancelled,retriable-status-codes",
			wantPreviousHosts: true,
		},
		{
			name:        "ignore previous hosts disabled",
			retries:     &networkingv1alpha3.HTTPRetry{Attempts: 2, RetryIgnorePreviousHosts: wrapperspb.Bool(false)},
			wantRetryOn: "connect-failure,refused-stream,unavailable,cancelled,retriable-status-codes",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy := forwardRoute(
				"test",
				&configv1.HttpRouteSettings{Retries: tc.retries},
			).GetRoute().
				GetRetryPolicy()
			if tc.wantNil {
				if policy != nil {
					t.Fatalf("retry policy = %+v, want nil", policy)
				}
				return
			}
			if policy.GetRetryOn() != tc.wantRetryOn ||
				!slices.Equal(policy.GetRetriableStatusCodes(), tc.wantCodes) {
				t.Errorf(
					"retry-on/codes = %q/%v, want %q/%v",
					policy.GetRetryOn(),
					policy.GetRetriableStatusCodes(),
					tc.wantRetryOn,
					tc.wantCodes,
				)
			}
			if got := len(policy.GetRetryHostPredicate()) == 1; got != tc.wantPreviousHosts {
				t.Errorf("previous-host predicate = %v, want %v", got, tc.wantPreviousHosts)
			}
			if tc.wantRemote {
				config := &previousprioritiesv3.PreviousPrioritiesConfig{}
				if policy.GetRetryPriority().GetName() != "envoy.retry_priorities.previous_priorities" {
					t.Fatalf("retry priority = %+v", policy.GetRetryPriority())
				}
				if err := policy.GetRetryPriority().GetTypedConfig().UnmarshalTo(config); err != nil {
					t.Fatalf("decode retry priority: %v", err)
				}
				if config.GetUpdateFrequency() != 2 {
					t.Errorf("retry priority update frequency = %d, want 2", config.GetUpdateFrequency())
				}
			} else if policy.GetRetryPriority() != nil {
				t.Errorf("retry priority = %+v, want nil", policy.GetRetryPriority())
			}
		})
	}
}
