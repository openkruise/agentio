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
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	configv1 "github.com/openkruise/agentio/api/config/v1"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	setstatehttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	directresponsev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/direct_response/v3"
	setstatenetworkv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/retry/host/previous_hosts/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/durationpb"
	networkingv1alpha3 "istio.io/api/networking/v1alpha3"
	"istio.io/istio/pkg/test"
	"istio.io/istio/pkg/util/sets"

	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
)

type gatewayGolden struct {
	Resources []gatewayGoldenResource `json:"resources"`
}

type gatewayGoldenResource struct {
	TypeURL  string          `json:"type_url"`
	Name     string          `json:"name"`
	Resource json.RawMessage `json:"resource"`
}

func TestSupportedGatewayGraphParity(t *testing.T) {
	got := normalizeGatewayResources(buildCompleteGatewayGraph(t))
	expected := readNormalizedGatewayGolden(t, "testdata/agentio-egress-gateway.json")
	if diff := semanticGatewayDiff(expected, got); len(diff) != 0 {
		t.Fatalf("Agentio gateway golden is stale:\n%s", strings.Join(diff, "\n"))
	}
}

func TestTLSOuterSNISeparatesInternalConnectionPools(t *testing.T) {
	resources := buildCompleteGatewayGraph(t)
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	chain := findFilterChain(t, listeners[MainInternal], tlsTerminateChain)
	config := &setstatenetworkv3.Config{}
	if err := chain.GetFilters()[0].GetTypedConfig().UnmarshalTo(config); err != nil {
		t.Fatalf("decode SNI capture before TCP proxy: %v", err)
	}
	values := config.GetOnNewConnection()
	if len(values) != 1 || values[0].GetObjectKey() != outerSNIKey {
		t.Fatalf("SNI capture must propagate exactly the outer SNI: %v", values)
	}
	state := values[0]
	// Envoy only includes Hashable shared state in the upstream pool key.
	// A plain string allows another SNI to inherit this connection's identity.
	if got := state.GetFactoryKey(); got != "envoy.hashable_string" {
		t.Errorf("outer SNI factory = %q, want envoy.hashable_string for pool isolation", got)
	}
	if got := state.GetSharedWithUpstream().String(); got != "ONCE" {
		t.Errorf("outer SNI sharing = %q, want ONCE for the internal listener hop", got)
	}
	if got := state.GetFormatString().GetTextFormatSource().GetInlineString(); got != "%REQUESTED_SERVER_NAME%" {
		t.Errorf("outer SNI format = %q, want ClientHello server name", got)
	}
}

func TestSupportedGatewayRuntimeInvariants(t *testing.T) {
	resources := buildCompleteGatewayGraph(t)
	clusters := messagesOf(t, resources, model.ClusterType, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	routes := messagesOf(
		t,
		resources,
		model.RouteType,
		func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} },
	)

	for listenerName, routeName := range map[string]string{
		ConnectTerminate: ConnectTerminate,
		MainInternal:     HTTPForwardProxy,
		MainForward:      TLSConnectOriginate,
	} {
		if got := findHCM(t, listeners[listenerName]).GetRds().GetRouteConfigName(); got != routeName {
			t.Errorf("listener %s RDS name = %q, want %q", listenerName, got, routeName)
		}
	}
	for listenerName, want := range map[string][]string{
		MainInternal: {"agentio.retry_buffer", "envoy.filters.http.ext_proc", "agentio.egress_target", "agentio.egress_authorization", proxyUpstreamStateFilterName, "envoy.filters.http.router"},
		MainForward:  {"envoy.filters.http.rbac", "agentio.retry_buffer", "envoy.filters.http.ext_proc", "agentio.fqdn_upstream", "agentio.egress_target", connectProxyTLSIdentityFilter, "agentio.egress_authorization", proxyUpstreamStateFilterName, "envoy.filters.http.router"},
	} {
		manager := findHCM(t, listeners[listenerName])
		if got := httpFilterNames(manager); !equalStrings(got, want) {
			t.Errorf("listener %s HTTP filter order = %v, want %v", listenerName, got, want)
		}
		if absolute := manager.GetHttpProtocolOptions().GetAllowAbsoluteUrl(); absolute != nil && !absolute.GetValue() {
			t.Errorf("listener %s rejects absolute-form", listenerName)
		}
	}

	connect := listeners[ConnectTerminate]
	if got := connect.GetFilterChains()[0].GetTransportSocket().GetName(); got != "envoy.transport_sockets.tls" {
		t.Errorf("CONNECT transport socket = %q, want envoy.transport_sockets.tls", got)
	}
	connectTLS := &tlsv3.DownstreamTlsContext{}
	if err := connect.GetFilterChains()[0].GetTransportSocket().GetTypedConfig().UnmarshalTo(connectTLS); err != nil {
		t.Fatalf("decode CONNECT TLS context: %v", err)
	}
	sans := connectTLS.GetCommonTlsContext().
		GetCombinedValidationContext().
		GetDefaultValidationContext().
		GetMatchTypedSubjectAltNames()
	if len(sans) != 1 || sans[0].GetSanType() != tlsv3.SubjectAltNameMatcher_URI ||
		sans[0].GetMatcher().GetPrefix() != "spiffe://cluster.local/" {
		t.Errorf("CONNECT strict SPIFFE SAN matchers = %+v", sans)
	}
	connectHCM := findHCM(t, connect)
	for _, filter := range connectHCM.GetHttpFilters() {
		if filter.GetName() != "agentio.connect_authority" {
			continue
		}
		config := &setstatehttpv3.Config{}
		if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
			t.Fatalf("decode CONNECT filter state: %v", err)
		}
		for _, state := range config.GetOnRequestHeaders() {
			if !state.GetFormatString().GetOmitEmptyValues() {
				t.Errorf("CONNECT filter-state key %q does not omit empty values", state.GetObjectKey())
			}
		}
	}
	tlsChain := findFilterChain(t, listeners[MainInternal], tlsTerminateChain)
	for _, filter := range tlsChain.GetFilters()[:2] {
		config := &setstatenetworkv3.Config{}
		if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
			t.Fatalf("decode TLS relay filter %s: %v", filter.GetName(), err)
		}
		for _, state := range config.GetOnNewConnection() {
			wantSkip := state.GetObjectKey() != model.FilterStateSandboxID && state.GetObjectKey() != "sandbox.token"
			if state.GetSkipIfEmpty() != wantSkip || !state.GetFormatString().GetOmitEmptyValues() {
				t.Errorf(
					"TLS relay key %q: skip_if_empty must be %v and omit_empty_values must be true",
					state.GetObjectKey(), wantSkip,
				)
			}
		}
	}
	rawTCP := findFilterChain(t, listeners[MainForward], forwardTCPChain)
	if got, want := networkFilterNames(rawTCP), []string{
		"envoy.filters.network.set_filter_state",
		"agentio.tcp_policy",
		"envoy.filters.network.tcp_proxy",
	}; !equalStrings(got, want) {
		t.Errorf("MainForward raw-TCP filter order = %v, want %v", got, want)
	}
	forwardApp := listeners[MainForward].GetFilterChainMatcher()
	const (
		transportProtocolInputType   = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.TransportProtocolInput"
		applicationProtocolInputType = "type.googleapis.com/envoy.extensions.matching.common_inputs.network.v3.ApplicationProtocolInput"
	)
	if got := forwardApp.GetMatcherTree().
		GetInput().
		GetTypedConfig().
		GetTypeUrl(); got != applicationProtocolInputType {
		t.Errorf("MainForward application fallback input = %q, want %q", got, applicationProtocolInputType)
	}
	decisions := []struct {
		name string
		got  string
		want string
	}{
		{
			"MainForward HTTP/1.1",
			forwardApp.GetMatcherTree().GetExactMatchMap().GetMap()["'http/1.1'"].GetAction().GetName(),
			forwardHTTPChain,
		},
		{
			"MainForward h2c",
			forwardApp.GetMatcherTree().GetExactMatchMap().GetMap()["'h2c'"].GetAction().GetName(),
			forwardHTTPChain,
		},
		{"MainForward TCP fallback", forwardApp.GetOnNoMatch().GetAction().GetName(), forwardTCPChain},
	}

	// Gateway exclusions only affect the native policy's termination branch.
	internalMatcher := routingMatcher(listeners[MainInternal])
	internalTree := internalMatcher.GetMatcherTree()
	if got := internalTree.GetInput().GetTypedConfig().GetTypeUrl(); got != transportProtocolInputType {
		t.Errorf("MainInternal outer matcher input = %q, want %q", got, transportProtocolInputType)
	}
	policyMatcher := internalTree.GetExactMatchMap().GetMap()["tls"].GetMatcher()
	if policyMatcher.GetOnNoMatch().GetAction().GetName() != sniDenyChain {
		t.Fatal("missing native module output must deny")
	}
	for action, chain := range map[string]string{"terminate": tlsTerminateChain, "passthrough": forwardTLSChain, "deny": sniDenyChain} {
		decision := policyMatcher.GetMatcherTree().GetExactMatchMap().GetMap()[action]
		if action == "terminate" {
			decision = decision.GetMatcher().GetOnNoMatch()
		}
		decisions = append(
			decisions,
			struct {
				name string
				got  string
				want string
			}{
				"MainInternal " + action,
				decision.GetAction().GetName(),
				chain,
			},
		)
	}
	internalApp := internalMatcher.GetOnNoMatch().GetMatcher()
	if got := internalApp.GetMatcherTree().
		GetInput().
		GetTypedConfig().
		GetTypeUrl(); got != applicationProtocolInputType {
		t.Errorf("MainInternal application fallback input = %q, want %q", got, applicationProtocolInputType)
	}
	decisions = append(
		decisions,
		struct {
			name string
			got  string
			want string
		}{
			"MainInternal HTTP/1.1",
			internalApp.GetMatcherTree().GetExactMatchMap().GetMap()["'http/1.1'"].GetAction().GetName(),
			forwardHTTPChain,
		},
		struct {
			name string
			got  string
			want string
		}{
			"MainInternal h2c",
			internalApp.GetMatcherTree().GetExactMatchMap().GetMap()["'h2c'"].GetAction().GetName(),
			forwardHTTPChain,
		},
		struct {
			name string
			got  string
			want string
		}{
			"MainInternal TCP fallback",
			internalApp.GetOnNoMatch().GetAction().GetName(),
			forwardTCPChain,
		},
	)
	for _, decision := range decisions {
		if decision.got != decision.want {
			t.Errorf("%s decision = %q, want %q", decision.name, decision.got, decision.want)
		}
	}

	for _, routeName := range []string{HTTPForwardProxy, TLSConnectOriginate} {
		for _, virtualHost := range routes[routeName].GetVirtualHosts() {
			for _, route := range virtualHost.GetRoutes() {
				action := route.GetRoute()
				if action == nil {
					continue
				}
				if action.GetTimeout() == nil {
					t.Errorf(
						"route %s/%s leaves timeout unset, falling back to Envoy's default 15s",
						routeName,
						virtualHost.GetName(),
					)
				}
				if grpc := action.GetMaxGrpcTimeout(); grpc != nil && !proto.Equal(grpc, action.GetTimeout()) {
					t.Errorf(
						"route %s/%s max_grpc_timeout = %v, want %v",
						routeName,
						virtualHost.GetName(),
						grpc,
						action.GetTimeout(),
					)
				}
				if stream := action.GetMaxStreamDuration(); stream != nil &&
					(stream.GetMaxStreamDuration().AsDuration() != 0 || stream.GetGrpcTimeoutHeaderMax().AsDuration() != 0) {
					t.Errorf(
						"route %s/%s max_stream_duration = %v, want zero-valued no-timeout",
						routeName,
						virtualHost.GetName(),
						stream,
					)
				}
			}
		}
	}

	if clusters["BlackHoleCluster"] != nil {
		t.Fatal("direct denial must not generate an upstream black-hole cluster")
	}
	deny := &directresponsev3.Config{}
	denyChain := findFilterChain(t, listeners[MainInternal], sniDenyChain)
	if err := denyChain.GetFilters()[1].GetTypedConfig().UnmarshalTo(deny); err != nil {
		t.Fatalf("decode direct SNI denial: %v", err)
	}
	if deny.Response != nil {
		t.Fatal("SNI denial must not write application data")
	}
}

func TestSemanticGatewayDiffReportsFieldsAndDirection(t *testing.T) {
	key := gatewayResourceKey(model.ClusterType, "example")
	want := map[string]proto.Message{key: &clusterv3.Cluster{
		Name:           "example",
		ConnectTimeout: durationpb.New(7 * time.Second),
	}}
	got := map[string]proto.Message{key: &clusterv3.Cluster{
		Name:           "example",
		ConnectTimeout: durationpb.New(10 * time.Second),
	}}

	diff := strings.Join(semanticGatewayDiff(want, got), "\n")
	for _, fragment := range []string{
		"~ protobuf diff (-expected +actual): " + displayGatewayResourceKey(key),
		`"connect_timeout"`,
	} {
		if !strings.Contains(diff, fragment) {
			t.Fatalf("semantic diff does not contain %q:\n%s", fragment, diff)
		}
	}
	for _, line := range []struct {
		prefix string
		value  string
	}{
		{prefix: "-", value: `"seconds": int64(7)`},
		{prefix: "+", value: `"seconds": int64(10)`},
	} {
		if !diffHasLine(diff, line.prefix, line.value) {
			t.Fatalf("semantic diff does not contain %sexpected/actual value %s:\n%s", line.prefix, line.value, diff)
		}
	}
}

func diffHasLine(diff, prefix, value string) bool {
	for line := range strings.SplitSeq(diff, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) && strings.Contains(line, value) {
			return true
		}
	}
	return false
}

func TestGatewayResourcesValidate(t *testing.T) {
	for key, message := range readNormalizedGatewayGolden(t, "testdata/agentio-egress-gateway.json") {
		var err error
		switch resource := message.(type) {
		case *clusterv3.Cluster:
			err = resource.ValidateAll()
		case *listenerv3.Listener:
			err = resource.ValidateAll()
		case *routev3.RouteConfiguration:
			err = resource.ValidateAll()
		}
		if err != nil {
			t.Errorf("%s: %v", key, err)
		}
	}
}

func buildCompleteGatewayGraph(t *testing.T) []model.Resource {
	t.Helper()
	test.SetForTest(t, &features.EnableSNITrafficPolicy, true)
	test.SetForTest(t, &features.GatewayConnectTimeout, 7*time.Second)
	test.SetForTest(t, &features.GatewayRootCAPath, "/etc/ssl/cert.pem")
	resources, err := Build(Inputs{
		Gateway: model.Gateway{
			Namespace: "agentio-system",
			Name:      "egress",
			Config: &configv1.EgressGateway{
				TlsTermination: &configv1.TlsTerminationConfig{
					IncludeHosts: []string{"*.example.com"},
					ExcludeHosts: []string{"legacy.example.com"},
				},
				Tcp: &configv1.TcpSettings{
					IdleTimeout:           durationpb.New(2 * time.Minute),
					MaxConnectionDuration: durationpb.New(10 * time.Minute),
				},
				Http: &configv1.GatewayHttpSettings{
					StreamIdleTimeout: durationpb.New(3 * time.Minute),
					Routing: &configv1.HttpRoutingSettings{
						Fallback: &configv1.HttpRouteSettings{
							Timeout: durationpb.New(12 * time.Second),
						},
						HostOverrides: []*configv1.HttpRouteOverride{{
							Hosts: []string{"api.example.com", "*.api.example.com"},
							Settings: &configv1.HttpRouteSettings{
								Timeout: durationpb.New(4 * time.Second),
								Retries: &networkingv1alpha3.HTTPRetry{
									Attempts:      3,
									PerTryTimeout: durationpb.New(time.Second),
									RetryOn:       "connect-failure,refused-stream",
								},
							},
						}},
					},
				},
				ConnectRateLimit: &configv1.LocalRateLimitSettings{
					TokenBucket: &configv1.TokenBucket{
						MaxTokens:     20,
						TokensPerFill: 5,
						FillInterval:  durationpb.New(time.Second),
					},
					Descriptors: []*configv1.RateLimitDescriptor{{
						Entries: []*configv1.RateLimitEntry{{
							Key: "peer",
							Cel: `string(filter_state["` + model.FilterStatePeerPrincipal + `"])`,
						}},
						TokenBucket: &configv1.TokenBucket{
							MaxTokens:     2,
							TokensPerFill: 1,
							FillInterval:  durationpb.New(time.Second),
						},
					}},
				},
			},
		},
		GlobalExtProc: &configv1.ExtProcProvider{
			Service:          "epe.agentio-system.svc",
			Port:             9002,
			MessageTimeout:   "350ms",
			FailureModeAllow: true,
			Request: &configv1.ProcessingModeOptions{
				HeaderMode: configv1.HeaderSendMode_SEND,
				Attributes: []string{"request.id"},
			},
			Response: &configv1.ProcessingModeOptions{
				HeaderMode: configv1.HeaderSendMode_SEND,
				Attributes: []string{"response.code"},
			},
			ClusterSettings: &configv1.ClusterSettings{
				Http: &configv1.HttpSettings{
					MaxConcurrentStreams:     73,
					MaxRequestsPerConnection: 41,
				},
			},
		},
		TrustDomain: "cluster.local",
	})
	if err != nil {
		t.Fatalf("build complete gateway graph: %v", err)
	}
	return resources
}

func normalizeGatewayResources(resources []model.Resource) map[string]proto.Message {
	result := make(map[string]proto.Message, len(resources))
	for _, resource := range resources {
		var message proto.Message
		switch resource.Key.TypeURL {
		case model.ClusterType:
			message = &clusterv3.Cluster{}
		case model.ListenerType:
			message = &listenerv3.Listener{}
		case model.RouteType:
			message = &routev3.RouteConfiguration{}
		default:
			continue
		}
		if err := resource.Value.UnmarshalTo(message); err != nil {
			panic(fmt.Sprintf("unmarshal gateway resource %s: %v", resource.Key.Name, err))
		}
		result[gatewayResourceKey(resource.Key.TypeURL, resource.XDSName)] = message
	}
	return result
}

func readNormalizedGatewayGolden(t *testing.T, path string) map[string]proto.Message {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read gateway golden %s: %v", path, err)
	}
	var golden gatewayGolden
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatalf("decode gateway golden %s: %v", path, err)
	}
	result := make(map[string]proto.Message, len(golden.Resources))
	for _, resource := range golden.Resources {
		message := newGatewayMessage(t, resource.TypeURL)
		if err := protojson.Unmarshal(resource.Resource, message); err != nil {
			t.Fatalf("decode %s %s: %v", resource.TypeURL, resource.Name, err)
		}
		result[gatewayResourceKey(resource.TypeURL, resource.Name)] = message
	}
	return result
}

func newGatewayMessage(t *testing.T, typeURL string) proto.Message {
	t.Helper()
	switch typeURL {
	case model.ClusterType:
		return &clusterv3.Cluster{}
	case model.ListenerType:
		return &listenerv3.Listener{}
	case model.RouteType:
		return &routev3.RouteConfiguration{}
	default:
		t.Fatalf("unsupported gateway golden type %q", typeURL)
		return nil
	}
}

func semanticGatewayDiff(want, got map[string]proto.Message) []string {
	keys := sets.NewWithLength[string](len(want) + len(got))
	for key := range want {
		keys.Insert(key)
	}
	for key := range got {
		keys.Insert(key)
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)

	var result []string
	for _, key := range ordered {
		left, wantFound := want[key]
		right, gotFound := got[key]
		switch {
		case !wantFound:
			result = append(result, "+ actual only: "+displayGatewayResourceKey(key))
		case !gotFound:
			result = append(result, "- expected only: "+displayGatewayResourceKey(key))
		case !cmp.Equal(left, right, protocmp.Transform()):
			result = append(result, fmt.Sprintf(
				"~ protobuf diff (-expected +actual): %s\n%s",
				displayGatewayResourceKey(key),
				cmp.Diff(left, right, protocmp.Transform()),
			))
		}
	}
	return result
}

func gatewayResourceKey(typeURL, name string) string {
	return typeURL + "\x00" + name
}

func displayGatewayResourceKey(key string) string {
	typeURL, name, _ := strings.Cut(key, "\x00")
	return typeURL + "/" + name
}

// Keep the pre-migration fixture frozen and account for intentional forwarding changes.
