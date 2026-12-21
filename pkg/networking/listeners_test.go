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

	udpatypev1 "github.com/cncf/xds/go/udpa/type/v1"
	xdsmatcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extensionmatchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	localratelimitv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/local_ratelimit/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	setstatehttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	tlsinspectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	setstatenetworkv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	tcpproxyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	rlexprv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/rate_limit_descriptors/expr/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpupstreamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"istio.io/istio/pkg/test"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/config"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
)

func TestGatewayHTTP10(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		accept  bool
	}{
		{name: "default", content: "{}", accept: true},
		{name: "empty-http", content: "http: {}", accept: true},
		{name: "enabled", content: "http: {acceptHttp10: true}", accept: true},
		{name: "disabled", content: "http: {acceptHttp10: false}", accept: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway, err := config.Apply(tc.content, &configv1.EgressGateway{})
			if err != nil {
				t.Fatal(err)
			}
			for _, legacy := range []bool{false, true} {
				resources, err := Build(Inputs{
					LegacyGateway:    legacy,
					DiscoveryAddress: "agentiod.agentio-system.svc:15012",
					TrustDomain:      "cluster.local",
					Gateway:          testGateway(gateway),
				})
				if err != nil {
					t.Fatal(err)
				}
				listeners := messagesOf(t, resources, model.ListenerType, func() *listenerv3.Listener {
					return &listenerv3.Listener{}
				})
				for _, name := range []string{MainInternal, MainForward} {
					matcher := routingMatcher(listeners[name])
					if name == MainInternal {
						matcher = matcher.GetOnNoMatch().GetMatcher()
					}
					http10 := matcher.GetMatcherTree().GetExactMatchMap().GetMap()["'http/1.0'"]
					if chain := http10.GetAction().GetName(); chain != forwardHTTPChain {
						t.Errorf(
							"legacy=%v listener=%s: HTTP/1.0 routes to %q, want HTTP enforcement",
							legacy,
							name,
							chain,
						)
					}
					options := findHCM(t, listeners[name]).GetHttpProtocolOptions()
					if options.GetAcceptHttp_10() != tc.accept || options.GetDefaultHostForHttp_10() != "" {
						t.Errorf(
							"legacy=%v listener=%s: HTTP/1 options = %v, want acceptHttp10=%v without default host",
							legacy,
							name,
							options,
							tc.accept,
						)
					}
				}
				if findHCM(t, listeners[ConnectTerminate]).GetHttpProtocolOptions().GetAcceptHttp_10() {
					t.Errorf("legacy=%v: HTTP/1.0 enabled on outer CONNECT listener", legacy)
				}
			}
		})
	}
}

func TestConnectRateLimitPreservesDescriptorGroupsAndValues(t *testing.T) {
	b := &resourceBuilder{}
	bucket := &configv1.TokenBucket{MaxTokens: 10, TokensPerFill: 10, FillInterval: durationpb.New(time.Second)}
	settings := &configv1.LocalRateLimitSettings{Descriptors: []*configv1.RateLimitDescriptor{
		{Entries: []*configv1.RateLimitEntry{{Key: "namespace", Cel: `"demo"`}}, TokenBucket: bucket},
		{
			Entries: []*configv1.RateLimitEntry{
				{Key: "namespace", Cel: `"other"`},
				{Key: "workload", Cel: `"app"`},
				{Key: "scope", Value: "gateway"},
			},
			TokenBucket: bucket,
		},
	}}
	filter, err := b.localRateLimitFilter(settings)
	if err != nil {
		t.Fatal(err)
	}
	config := &localratelimitv3.LocalRateLimit{}
	if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
		t.Fatal(err)
	}
	if len(config.GetRateLimits()) != 2 {
		t.Fatalf("rate limit groups = %d, want 2", len(config.GetRateLimits()))
	}
	for i, descriptor := range settings.GetDescriptors() {
		actions := config.GetRateLimits()[i].GetActions()
		if len(actions) != len(descriptor.GetEntries()) {
			t.Fatalf("descriptor %d: wrong action count %d", i, len(actions))
		}
		for j, entry := range descriptor.GetEntries() {
			if entry.GetCel() == "" {
				generic := actions[j].GetGenericKey()
				if generic.GetDescriptorKey() != entry.GetKey() || generic.GetDescriptorValue() != entry.GetValue() {
					t.Fatalf("static descriptor entry lost: %v", generic)
				}
				continue
			}
			expression := &rlexprv3.Descriptor{}
			if err := actions[j].GetExtension().GetTypedConfig().UnmarshalTo(expression); err != nil {
				t.Fatal(err)
			}
			if expression.GetDescriptorKey() != entry.GetKey() || expression.GetText() != entry.GetCel() {
				t.Fatalf("descriptor %d entry %d changed key, order, or expression: %v", i, j, expression)
			}
		}
	}
}

// Application CONNECT is proxied to the original explicit proxy; it is not the
// HBONE CONNECT terminator.
func TestGatewayDisableClientConnect(t *testing.T) {
	processor := &configv1.ExtProcProvider{Service: "ext-proc.agentio-system.svc.cluster.local", Port: 9002}
	for _, tc := range []struct {
		name    string
		content string
		extProc *configv1.ExtProcProvider
		deny    bool
	}{
		{name: "default", content: "{}", extProc: processor},
		{name: "explicit false", content: "disableClientConnect: false"},
		{name: "without ext_proc", content: "disableClientConnect: true", deny: true},
		{name: "with ext_proc", content: "disableClientConnect: true", extProc: processor, deny: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway, err := config.Apply(tc.content, &configv1.EgressGateway{})
			if err != nil {
				t.Fatal(err)
			}
			resources, err := Build(Inputs{
				DiscoveryAddress: "agentiod.agentio-system.svc:15012",
				TrustDomain:      "cluster.local",
				Gateway:          testGateway(gateway),
				GlobalExtProc:    tc.extProc,
			})
			if err != nil {
				t.Fatal(err)
			}
			listeners := messagesOf(t, resources, model.ListenerType, func() *listenerv3.Listener {
				return &listenerv3.Listener{}
			})
			for _, name := range []string{MainInternal, MainForward, ConnectTerminate} {
				filters := httpFilterNames(findHCM(t, listeners[name]))
				deny := slices.Index(filters, "agentio.deny_client_connect")
				want := tc.deny && name != ConnectTerminate
				if (deny >= 0) != want {
					t.Errorf("%s filters = %v, want CONNECT denial = %v", name, filters, want)
				}
				if want && tc.extProc != nil && deny >= slices.Index(filters, "envoy.filters.http.ext_proc") {
					t.Errorf("%s must deny client CONNECT before ext_proc, got %v", name, filters)
				}
			}
		})
	}
}

func TestGatewayForwardProxyConnectSemantics(t *testing.T) {
	resources, err := Build(Inputs{
		DiscoveryAddress: "agentiod.agentio-system.svc:15012",
		TrustDomain:      "cluster.local",
		Gateway:          testGateway(nil),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	proxyTLS := clusters["tls_proxy_originate"]
	if proxyTLS == nil {
		t.Fatal("TLS proxy origination cluster not found")
	}
	if proxyTLS.GetType() != clusterv3.Cluster_ORIGINAL_DST ||
		proxyTLS.GetLbPolicy() != clusterv3.Cluster_CLUSTER_PROVIDED {
		t.Fatalf(
			"TLS proxy cluster type/lb = %v/%v, want ORIGINAL_DST/CLUSTER_PROVIDED",
			proxyTLS.GetType(),
			proxyTLS.GetLbPolicy(),
		)
	}
	protocol := &httpupstreamv3.HttpProtocolOptions{}
	if err := proxyTLS.GetTypedExtensionProtocolOptions()[httpProtocolOptionsType].UnmarshalTo(protocol); err != nil {
		t.Fatalf("decode TLS proxy HTTP options: %v", err)
	}
	if protocol.GetAutoConfig() == nil || protocol.GetUpstreamHttpProtocolOptions().GetAutoSni() ||
		protocol.GetUpstreamHttpProtocolOptions().GetAutoSanValidation() {
		t.Fatalf("TLS proxy HTTP options = %+v", protocol)
	}
	tlsContext := &tlsv3.UpstreamTlsContext{}
	if err := proxyTLS.GetTransportSocket().GetTypedConfig().UnmarshalTo(tlsContext); err != nil {
		t.Fatalf("decode TLS proxy transport socket: %v", err)
	}
	if tlsContext.GetCommonTlsContext().
		GetValidationContext().
		GetTrustedCa().
		GetFilename() !=
		features.ResolveGatewayRootCAPath() {
		t.Fatalf("TLS proxy trusted CA = %+v", tlsContext.GetCommonTlsContext().GetValidationContext().GetTrustedCa())
	}

	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} },
	)
	for routeName, clusterName := range map[string]string{
		HTTPForwardProxy:    PassthroughCluster,
		TLSConnectOriginate: "tls_proxy_originate",
	} {
		for _, virtualHost := range routes[routeName].GetVirtualHosts() {
			got := ordinaryRoutes(virtualHost)
			if len(got) != 2 || got[0].GetName() != "sandbox-connect" || got[1].GetName() != "default" {
				t.Fatalf("route %s virtual host %s routes = %+v", routeName, virtualHost.GetName(), got)
			}
			connect := got[0]
			if connect.GetMatch().GetConnectMatcher() == nil || connect.GetRoute().GetCluster() != clusterName ||
				connect.GetRoute().GetTimeout().AsDuration() != 0 || len(connect.GetRoute().GetUpgradeConfigs()) != 1 ||
				connect.GetRoute().GetUpgradeConfigs()[0].GetUpgradeType() != "CONNECT" ||
				connect.GetRoute().GetUpgradeConfigs()[0].GetConnectConfig() != nil {
				t.Fatalf("route %s CONNECT = %+v", routeName, connect)
			}
		}
	}

	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	clearHCM := findHCM(t, listeners[MainInternal])
	tlsHCM := findHCM(t, listeners[MainForward])
	if !clearHCM.GetHttp2ProtocolOptions().GetAllowConnect() || !tlsHCM.GetHttp2ProtocolOptions().GetAllowConnect() {
		t.Fatal("both forward HCMs must allow HTTP/2 CONNECT")
	}
	if hasHTTPFilter(clearHCM, connectProxyTLSIdentityFilter) {
		t.Fatal("clear HTTP proxy gained TLS identity filter")
	}
	var identity *hcmv3.HttpFilter
	for _, filter := range tlsHCM.GetHttpFilters() {
		if filter.GetName() == connectProxyTLSIdentityFilter {
			identity = filter
			break
		}
	}
	if identity == nil {
		t.Fatal("HTTPS proxy TLS identity filter not found")
	}
	wrapper := &extensionmatchingv3.ExtensionWithMatcher{}
	if err := identity.GetTypedConfig().UnmarshalTo(wrapper); err != nil {
		t.Fatalf("decode TLS identity wrapper: %v", err)
	}
	if err := wrapper.ValidateAll(); err != nil {
		t.Fatalf("validate TLS identity wrapper: %v", err)
	}
	matchers := wrapper.GetXdsMatcher().GetMatcherList().GetMatchers()
	if len(matchers) != 1 {
		t.Fatalf("TLS identity matcher count = %d", len(matchers))
	}
	notConnect := matchers[0].GetPredicate().GetNotMatcher().GetSinglePredicate()
	method := &matcherv3.HttpRequestHeaderMatchInput{}
	if notConnect == nil || notConnect.GetInput().GetTypedConfig().UnmarshalTo(method) != nil ||
		method.GetHeaderName() != ":method" || notConnect.GetValueMatch().GetExact() != "CONNECT" {
		t.Fatalf("TLS identity method matcher = %+v", notConnect)
	}
	setState := &setstatehttpv3.Config{}
	if err := wrapper.GetExtensionConfig().GetTypedConfig().UnmarshalTo(setState); err != nil {
		t.Fatalf("decode TLS identity set-filter-state: %v", err)
	}
	values := setState.GetOnRequestHeaders()
	if len(values) != 2 || values[0].GetObjectKey() != "envoy.network.upstream_server_name" ||
		values[1].GetObjectKey() != "envoy.network.upstream_subject_alt_names" {
		t.Fatalf("TLS identity values = %+v", values)
	}
}

func TestSNIHostMismatchConditionUsesProxyAuthorityForConnect(t *testing.T) {
	environment, err := cel.NewEnv(
		cel.Variable("request", cel.DynType),
		cel.Variable("filter_state", cel.MapType(cel.StringType, cel.BytesType)),
		ext.Strings(),
	)
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := environment.Compile(sniHostMismatchExprText)
	if issues != nil && issues.Err() != nil {
		t.Fatalf("compile SNI mismatch expression: %v", issues.Err())
	}
	program, err := environment.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, host string
		want               bool
	}{
		{name: "ordinary mismatch denied", method: "GET", host: "target.example:443", want: true},
		{name: "CONNECT target differs from proxy SNI", method: "CONNECT", host: "target.example:443", want: false},
		{name: "ordinary match allowed", method: "GET", host: "proxy.example:8443", want: false},
		{name: "FQDN match allowed", method: "GET", host: "proxy.example.", want: false},
		{name: "FQDN with port allowed", method: "GET", host: "proxy.example.:443", want: false},
		{name: "FQDN match is case insensitive", method: "GET", host: "PROXY.Example.:8443", want: false},
		{name: "FQDN mismatch denied", method: "GET", host: "target.example.:443", want: true},
		{name: "multiple trailing dots denied", method: "GET", host: "proxy.example..:443", want: true},
		{name: "subdomain mismatch denied", method: "GET", host: "sub.proxy.example.:443", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, _, err := program.Eval(map[string]any{
				"request":      map[string]any{"method": tc.method, "host": tc.host},
				"filter_state": map[string][]byte{outerSNIKey: []byte("proxy.example")},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := result.Value().(bool); !ok || got != tc.want {
				t.Fatalf("condition = %v (%T), want %v", result.Value(), result.Value(), tc.want)
			}
		})
	}
}

func TestBuildWithoutSNITrafficPolicyUsesProtocolMatcher(t *testing.T) {
	resources, err := Build(Inputs{
		DiscoveryAddress: "agentiod.agentio-system.svc:15012",
		TrustDomain:      "cluster.local",
		Gateway:          testGateway(nil),
		GlobalExtProc: &configv1.ExtProcProvider{
			Service: "ext-proc.agentio-system.svc.cluster.local",
			Port:    9002,
		},
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	internal := listeners[MainInternal]
	gotChains := make([]string, 0, len(internal.GetFilterChains()))
	for _, chain := range internal.GetFilterChains() {
		gotChains = append(gotChains, chain.GetName())
	}
	if want := []string{
		forwardHTTPChain,
		forwardTCPChain,
		forwardTLSChain,
		sniDenyChain,
		ProxyTLSChain,
	}; !equalStrings(
		gotChains,
		want,
	) {
		t.Fatalf("MainInternal filter chains = %v, want %v without SNI policy runtime", gotChains, want)
	}
	tls := routingMatcher(internal).GetMatcherTree().GetExactMatchMap().GetMap()["tls"]
	actions := tls.GetMatcher().GetMatcherTree().GetExactMatchMap().GetMap()
	if actions["passthrough"].GetAction().GetName() != forwardTLSChain || actions["terminate"] != nil {
		t.Fatal("static mode without hosts must default to passthrough without a termination chain")
	}
}

func TestLegacyStaticSNIMatcherOmitsEmptyHostGroups(t *testing.T) {
	resources, err := Build(Inputs{
		LegacyGateway:    true,
		DiscoveryAddress: "agentiod.agentio-system.svc:15012",
		TrustDomain:      "cluster.local",
		Gateway: testGateway(&configv1.EgressGateway{
			TlsTermination: &configv1.TlsTerminationConfig{
				IncludeHosts: []string{"*.example.com"},
			},
		}),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	domains := &xdsmatcherv3.ServerNameMatcher{}
	if err := routingMatcher(listeners[MainInternal]).
		GetMatcherTree().
		GetCustomMatch().
		GetTypedConfig().
		UnmarshalTo(domains); err != nil {
		t.Fatalf("unmarshal static SNI matcher: %v", err)
	}
	for _, domain := range domains.GetDomainMatchers() {
		if len(domain.GetDomains()) == 0 {
			t.Fatalf("static SNI matcher contains an empty domain group: %+v", domains)
		}
	}
}

func TestTLSPassthroughUsesAuthorizedDestination(t *testing.T) {
	resources := buildGatewayGraph(t, false)
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	chain := findFilterChain(t, listeners[MainInternal], forwardTLSChain)
	if want := []string{
		"agentio.tcp_policy",
		"envoy.filters.network.tcp_proxy",
	}; !equalStrings(
		networkFilterNames(chain),
		want,
	) {
		t.Fatalf("TLS passthrough filters = %v", networkFilterNames(chain))
	}
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	cluster := clusters[TLSPassthrough]
	if cluster.GetType() != clusterv3.Cluster_ORIGINAL_DST || cluster.TransportSocket != nil ||
		len(cluster.TypedExtensionProtocolOptions) != 0 {
		t.Fatalf("TLS passthrough must use a raw ORIGINAL_DST cluster: %v", cluster)
	}
	proxy := &tcpproxyv3.TcpProxy{}
	if err := chain.Filters[1].GetTypedConfig().UnmarshalTo(proxy); err != nil {
		t.Fatal(err)
	}
	if proxy.GetCluster() != TLSPassthrough {
		t.Fatalf("TLS proxy cluster = %q", proxy.GetCluster())
	}
}

func TestPostTLSForwardingUsesOuterSNI(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		resources := buildGatewayGraph(t, legacy)
		listeners := messagesOf(
			t,
			resources,
			model.ListenerType,
			func() *listenerv3.Listener { return &listenerv3.Listener{} },
		)
		forward := listeners[MainForward]
		var inspectors []string
		for _, filter := range forward.GetListenerFilters() {
			inspectors = append(inspectors, filter.GetName())
		}
		want := []string{"envoy.filters.listener.original_dst", "envoy.filters.listener.http_inspector"}
		if !equalStrings(inspectors, want) {
			t.Errorf("legacy=%v: post-TLS inspectors = %v, want %v", legacy, inspectors, want)
		}
		chain := findFilterChain(t, forward, forwardTCPChain)
		wantFilters := []string{"envoy.filters.network.set_filter_state", "envoy.filters.network.tcp_proxy"}
		wantValues := 2
		if !legacy {
			wantFilters = []string{
				"envoy.filters.network.set_filter_state",
				"agentio.tcp_policy",
				"envoy.filters.network.tcp_proxy",
			}
		}
		if !equalStrings(
			networkFilterNames(chain),
			wantFilters,
		) {
			t.Errorf(
				"legacy=%v: TCP filters = %v, want outer TLS identity and TCP proxy",
				legacy,
				networkFilterNames(chain),
			)
			continue
		}
		identity := &setstatenetworkv3.Config{}
		if err := chain.GetFilters()[0].GetTypedConfig().UnmarshalTo(identity); err != nil {
			t.Fatal(err)
		}
		values := identity.GetOnNewConnection()
		if len(values) != wantValues {
			t.Fatalf("TCP TLS identity = %v, want SNI and SAN", values)
		}
		wantSNIKey := outerSNIKey
		if legacy {
			wantSNIKey = legacyOuterSNIKey
		}
		for i, key := range []string{upstreamServerNameKey, upstreamSubjectAltNamesKey} {
			if values[i].GetObjectKey() != key || values[i].GetFormatString().GetTextFormatSource().GetInlineString() !=
				"%FILTER_STATE("+wantSNIKey+":PLAIN)%" {
				t.Errorf("legacy=%v: TLS identity %s must use outer SNI: %v", legacy, key, values[i])
			}
		}
		proxy := &tcpproxyv3.TcpProxy{}
		if err := chain.GetFilters()[len(wantFilters)-1].GetTypedConfig().UnmarshalTo(proxy); err != nil {
			t.Fatal(err)
		}
		if proxy.GetCluster() != TLSProxyOriginate {
			t.Errorf("TCP cluster = %q, want original-destination TLS", proxy.GetCluster())
		}
		clusters := messagesOf(
			t,
			resources,
			model.ClusterType,
			func() *clusterv3.Cluster { return &clusterv3.Cluster{} },
		)
		cluster := clusters[TLSProxyOriginate]
		if cluster.GetType() != clusterv3.Cluster_ORIGINAL_DST {
			t.Fatal("TCP must use the authorized numeric destination")
		}
		context := &tlsv3.UpstreamTlsContext{}
		if err := cluster.GetTransportSocket().GetTypedConfig().UnmarshalTo(context); err != nil {
			t.Fatal(err)
		}
		if alpn := context.GetCommonTlsContext().GetAlpnProtocols(); len(alpn) != 0 {
			t.Errorf("TCP must not advertise HTTP ALPN: %v", alpn)
		}
	}
}

func TestGatewayListenersUseSupportedAgentioSemantics(t *testing.T) {
	test.SetForTest(t, &features.EnableSNITrafficPolicy, true)
	resources, err := Build(Inputs{
		DiscoveryAddress: "agentiod.agentio-system.svc:15012",
		TrustDomain:      "cluster.local",
		Gateway:          testGateway(nil),
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)

	const (
		originalDst   = "envoy.filters.listener.original_dst"
		httpInspector = "envoy.filters.listener.http_inspector"
		tlsInspector  = "envoy.filters.listener.tls_inspector"
		sni           = "envoy_agentio_sni_policy"
	)
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	for name, want := range map[string][]string{
		MainInternal: {originalDst, httpInspector, tlsInspector, sni},
		MainForward:  {originalDst, httpInspector},
	} {
		assignment := clusters[name].GetLoadAssignment()
		if assignment.GetClusterName() != name {
			t.Fatalf("%s has incorrect internal load assignment: %v", name, assignment)
		}
		endpoint := assignment.Endpoints[0].LbEndpoints[0].GetEndpoint()
		if got := endpoint.GetAddress().GetEnvoyInternalAddress().GetServerListenerName(); got != name {
			t.Errorf("internal cluster %s routes to listener %q", name, got)
		}
		listener := listeners[name]
		got := make([]string, 0, len(listener.GetListenerFilters()))
		for _, filter := range listener.GetListenerFilters() {
			filterName := filter.GetName()
			if filterName == "envoy.filters.listener.dynamic_modules" {
				module := &udpatypev1.TypedStruct{}
				if err := filter.GetTypedConfig().UnmarshalTo(module); err != nil {
					t.Fatal(err)
				}
				filterName = module.Value.Fields["filter_name"].GetStringValue()
			}
			got = append(got, filterName)
			if filterName == tlsInspector {
				config := &tlsinspectorv3.TlsInspector{}
				if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
					t.Fatalf("unmarshal %s TLS inspector: %v", name, err)
				}
				if config.GetInitialReadBufferSize().GetValue() != 16*1024 {
					t.Errorf(
						"listener %s TLS inspector initial read buffer = %d, want 16384",
						name,
						config.GetInitialReadBufferSize().GetValue(),
					)
				}
			}
		}
		if !equalStrings(got, want) {
			t.Errorf("listener %s filters = %v, want %v", name, got, want)
		}
	}

	tlsChain := findFilterChain(t, listeners[MainInternal], tlsTerminateChain)
	if got := tlsChain.GetTransportSocketConnectTimeout().AsDuration(); got != 15*time.Second {
		t.Errorf("TLS termination transport-socket connect timeout = %s, want 15s", got)
	}

	connectHCM := findHCM(t, listeners[ConnectTerminate])
	keepalive := connectHCM.GetHttp2ProtocolOptions().GetConnectionKeepalive()
	if got := keepalive.GetInterval().AsDuration(); got != 10*time.Second {
		t.Errorf("CONNECT keepalive interval = %s, want 10s", got)
	}
	if got := keepalive.GetTimeout().AsDuration(); got != 20*time.Second {
		t.Errorf("CONNECT keepalive timeout = %s, want 20s", got)
	}
	if connectHCM.GetForwardClientCertDetails() != hcmv3.HttpConnectionManager_SANITIZE ||
		connectHCM.GetSetCurrentClientCertDetails() != nil {
		t.Error("CONNECT must not propagate caller-controlled XFCC state")
	}

	for _, name := range []string{MainInternal, MainForward} {
		hcm := findHCM(t, listeners[name])
		if !hcm.Proxy_100Continue {
			t.Errorf("listener %s must proxy 100-continue responses", name)
		}
		if len(hcm.GetUpgradeConfigs()) != 1 || hcm.GetUpgradeConfigs()[0].GetUpgradeType() != "websocket" {
			t.Errorf("listener %s HCM websocket upgrades = %+v", name, hcm.GetUpgradeConfigs())
		}
	}
	for _, name := range []string{ConnectTerminate, MainInternal, MainForward} {
		hcm := findHCM(t, listeners[name])
		if hcm.GetServerName() != "" {
			t.Errorf("listener %s must leave server_name unset", name)
		}
		if hcm.GetServerHeaderTransformation() != hcmv3.HttpConnectionManager_PASS_THROUGH {
			t.Errorf("listener %s must preserve the upstream Server header without adding one", name)
		}
		router := &routerv3.Router{}
		if err := hcm.HttpFilters[len(hcm.HttpFilters)-1].GetTypedConfig().UnmarshalTo(router); err != nil {
			t.Fatal(err)
		}
		if !router.GetSuppressEnvoyHeaders() {
			t.Errorf("listener %s router must suppress generated x-envoy headers", name)
		}
	}
}

// A silent client must be disconnected after inspection expires, including
// when TLS termination or SNI policy changes the listener's matcher tree.
func TestGatewayProtocolDetectionTimeoutClosesConnection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		legacyGateway  bool
		sniPolicy      bool
		timeout        time.Duration
		tlsTermination *configv1.TlsTerminationConfig
	}{
		{name: "passthrough"},
		{name: "custom timeout", timeout: 1500 * time.Millisecond},
		{name: "static TLS", tlsTermination: &configv1.TlsTerminationConfig{IncludeHosts: []string{"*.example.com"}}},
		{name: "SNI policy", sniPolicy: true},
		{name: "legacy passthrough", legacyGateway: true},
		{name: "legacy custom timeout", legacyGateway: true, timeout: 2500 * time.Millisecond},
		{name: "legacy static TLS", legacyGateway: true, tlsTermination: &configv1.TlsTerminationConfig{IncludeHosts: []string{"*.example.com"}}},
		{name: "legacy SNI policy", legacyGateway: true, sniPolicy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test.SetForTest(t, &features.EnableSNITrafficPolicy, tc.sniPolicy)
			if tc.timeout != 0 {
				test.SetForTest(t, &features.GatewayInspectionTimeout, tc.timeout)
			}
			resources, err := Build(Inputs{
				LegacyGateway:    tc.legacyGateway,
				DiscoveryAddress: "agentiod.agentio-system.svc:15012",
				TrustDomain:      "cluster.local",
				Gateway: testGateway(&configv1.EgressGateway{
					TlsTermination: tc.tlsTermination,
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			listeners := messagesOf(
				t,
				resources,
				model.ListenerType,
				func() *listenerv3.Listener { return &listenerv3.Listener{} },
			)
			for _, name := range []string{MainInternal, MainForward} {
				listener := listeners[name]
				if timeout := listener.GetListenerFiltersTimeout(); timeout.AsDuration() != features.GatewayInspectionTimeout {
					t.Errorf("%s inspection timeout = %v, want %s", name, timeout, features.GatewayInspectionTimeout)
				}
				if listener.GetContinueOnListenerFiltersTimeout() {
					t.Errorf("%s must close the connection when inspection times out", name)
				}
				// Non-HTTP traffic that completes inspection retains TCP forwarding.
				fallback := routingMatcher(listener).GetOnNoMatch()
				for fallback.GetMatcher() != nil {
					fallback = fallback.GetMatcher().GetOnNoMatch()
				}
				if got := fallback.GetAction().GetName(); got != forwardTCPChain {
					t.Fatalf("%s TCP fallback chain = %q, want %q", name, got, forwardTCPChain)
				}
				chain := findFilterChain(t, listener, forwardTCPChain)
				if got := chain.GetFilters()[len(chain.GetFilters())-1].GetName(); got != "envoy.filters.network.tcp_proxy" {
					t.Errorf("%s fallback ends with %q, want TCP proxy", name, got)
				}
			}
		})
	}
}

// A patch restoring the native timeout targets the first dynamic module.
// The SNI policy must survive upgrades with this patch still installed.
func TestInspectionDeadlinePatchPreservesSNI(t *testing.T) {
	test.SetForTest(t, &features.EnableSNITrafficPolicy, true)
	inputs := Inputs{
		Gateway:          testGateway(nil),
		DiscoveryAddress: "agentiod:15012",
		TrustDomain:      "cluster.local",
	}
	baseline, err := Build(inputs)
	if err != nil {
		t.Fatal(err)
	}
	newListener := func() *listenerv3.Listener { return &listenerv3.Listener{} }
	want := messagesOf(t, baseline, model.ListenerType, newListener)
	// Existing patches explicitly set one second, overriding the new default.
	for _, listener := range []string{MainInternal, MainForward} {
		want[listener].ListenerFiltersTimeout = durationpb.New(time.Second)
	}
	const dynamicModule = "envoy.filters.listener.dynamic_modules"
	deadline := &model.ListenerMatch{Name: MainInternal, ListenerFilter: dynamicModule}
	marker := &listenerv3.ListenerFilter{Name: "remove-deadline"}
	for name, edits := range map[string][]model.EnvoyPatch{
		"replace and remove marker": {
			{
				Operation: model.PatchReplace,
				Target:    model.ListenerFilterPatch{Match: deadline, Value: marker},
			},
			{
				Operation: model.PatchRemove,
				Target: model.ListenerFilterPatch{
					Match: &model.ListenerMatch{Name: MainInternal, ListenerFilter: marker.Name},
				},
			},
		},
		"move HTTP inspector": {
			{
				Operation: model.PatchRemove,
				Target: model.ListenerFilterPatch{
					Match: &model.ListenerMatch{Name: MainInternal, ListenerFilter: httpInspectorFilter.Name},
				},
			},
			{
				Operation: model.PatchReplace,
				Target:    model.ListenerFilterPatch{Match: deadline, Value: httpInspectorFilter},
			},
		},
		"timeout only": {},
	} {
		t.Run(name, func(t *testing.T) {
			for _, listener := range []string{MainInternal, MainForward} {
				edits = append(edits, model.EnvoyPatch{
					Operation: model.PatchMerge,
					Target: model.ListenerPatch{
						Match: &model.ListenerMatch{Name: listener},
						Value: &listenerv3.Listener{ListenerFiltersTimeout: durationpb.New(time.Second)},
					},
				})
			}
			edits = append(edits, model.EnvoyPatch{
				Operation: model.PatchRemove,
				Target: model.ListenerFilterPatch{
					Match: &model.ListenerMatch{Name: MainForward, ListenerFilter: dynamicModule},
				},
			})
			patch, err := model.NewGatewayPatch(model.GatewayPatchMetadata{
				Namespace: "agentio-system",
				Name:      "native-timeout",
				Source:    "test",
			}, 0, []string{"agentio-system/egress"}, edits)
			if err != nil {
				t.Fatal(err)
			}
			inputs.GatewayPatches = []model.GatewayPatch{patch}
			resources, err := Build(inputs)
			if err != nil {
				t.Fatal(err)
			}
			got := messagesOf(t, resources, model.ListenerType, newListener)
			for _, listener := range []string{MainInternal, MainForward} {
				if !proto.Equal(got[listener], want[listener]) {
					t.Errorf("%s changed after applying the native timeout patch", listener)
				}
			}
		})
	}
}

func routingMatcher(listener *listenerv3.Listener) *xdsmatcherv3.Matcher {
	matcher := listener.GetFilterChainMatcher()
	if matcher.GetMatcherTree().GetInput().GetName() == "tls-action" {
		return matcher.GetOnNoMatch().GetMatcher()
	}
	return matcher
}

func TestSNIValidationUsesRustActions(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		test.SetForTest(t, &features.EnableSNITrafficPolicy, enabled)
		for _, legacy := range []bool{false, true} {
			resources, err := Build(Inputs{
				LegacyGateway:    legacy,
				DiscoveryAddress: "agentiod.agentio-system.svc:15012",
				TrustDomain:      "cluster.local",
				Gateway: testGateway(&configv1.EgressGateway{TlsTermination: &configv1.TlsTerminationConfig{
					IncludeHosts: []string{"*"},
					ExcludeHosts: []string{"*"},
				}}),
			})
			if err != nil {
				t.Fatal(err)
			}
			listeners := messagesOf(
				t,
				resources,
				model.ListenerType,
				func() *listenerv3.Listener { return &listenerv3.Listener{} },
			)
			internal := listeners[MainInternal]
			var module *udpatypev1.TypedStruct
			for _, filter := range internal.ListenerFilters {
				if filter.Name != "envoy.filters.listener.dynamic_modules" {
					continue
				}
				config := &udpatypev1.TypedStruct{}
				if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
					t.Fatal(err)
				}
				if config.Value.Fields["filter_name"].GetStringValue() == "envoy_agentio_sni_policy" {
					module = config
				}
			}
			if legacy {
				if module != nil {
					t.Fatal("legacy gateway must not load the native listener")
				}
				continue
			}
			if module == nil {
				t.Fatal("native gateway must validate SNI even with policy disabled")
			}
			if internal.GetFilterChainMatcher().GetMatcherList() != nil {
				t.Fatal("SNI validation must not be duplicated in an Envoy predicate")
			}
			findFilterChain(t, internal, sniDenyChain)
			settings := module.Value.Fields["filter_config"].GetStructValue().Fields["value"].GetStructValue()
			if settings.Fields["policy_enabled"] == nil || settings.Fields["policy_enabled"].GetBoolValue() != enabled {
				t.Fatalf("unexpected SNI policy mode: %v", settings)
			}
			if (settings.Fields["include_hosts"] != nil) == enabled ||
				settings.Fields["exclude_hosts"].GetListValue().GetValues()[0].GetStringValue() != "*" {
				t.Fatalf("unexpected gateway host rules: %v", settings)
			}
			decision := internal.FilterChainMatcher.GetMatcherTree().GetExactMatchMap().GetMap()["tls"].GetMatcher()
			actions := decision.GetMatcherTree().GetExactMatchMap().GetMap()
			if got := actions["deny"].GetAction().GetName(); got != sniDenyChain {
				t.Fatalf("invalid SNI routes to %q, want denial", got)
			}
		}
	}
}
