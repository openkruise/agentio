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
	"testing"

	udpatypev1 "github.com/cncf/xds/go/udpa/type/v1"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/model"
)

// Every consumer of a named cache must receive the same configuration, including
// gateways without an EPE provider.
func TestGatewayDNSCacheSettings(t *testing.T) {
	configured := &configv1.DnsCacheSettings{
		MaxHosts:           new(uint32(8192)),
		MaxPendingRequests: new(uint32(2048)),
	}
	for _, tc := range []struct {
		name     string
		settings *configv1.DnsCacheSettings
		hosts    uint32
		pending  uint32
		custom   bool
	}{
		{"defaults", nil, 16384, 4096, false},
		{"empty settings", &configv1.DnsCacheSettings{}, 16384, 4096, false},
		{"configured", configured, 8192, 2048, false},
		{"capacity only", &configv1.DnsCacheSettings{MaxHosts: new(uint32(2048))}, 2048, 4096, false},
		{"pending only", &configv1.DnsCacheSettings{MaxPendingRequests: new(uint32(2048))}, 16384, 2048, false},
		{"configured custom restrictions", configured, 8192, 2048, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var authorization *configv1.EgressAuthorization
			if tc.custom {
				authorization = &configv1.EgressAuthorization{
					DeniedCidrs: []string{"100.100.100.200/32", "2001:db8::/64"},
				}
			}
			resources, err := Build(Inputs{
				EgressAuthorization: authorization,
				Gateway:             testGateway(&configv1.EgressGateway{DnsCache: tc.settings}),
				TrustDomain:         "cluster.local",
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
			listeners := messagesOf(
				t,
				resources,
				model.ListenerType,
				func() *listenerv3.Listener { return &listenerv3.Listener{} },
			)
			for _, name := range []string{
				PassthroughCluster, TLSConnectOriginate, TLSProxyOriginate, TLSPassthrough,
			} {
				if clusters[name].GetType() != clusterv3.Cluster_ORIGINAL_DST {
					t.Fatalf("%s must use ORIGINAL_DST", name)
				}
			}
			found := false
			for _, listener := range listeners {
				for _, chain := range listener.FilterChains {
					for _, filter := range chain.Filters {
						if filter.Name != "agentio.tcp_policy" {
							continue
						}
						typed := &udpatypev1.TypedStruct{}
						if err := filter.GetTypedConfig().UnmarshalTo(typed); err != nil {
							t.Fatal(err)
						}
						config := typed.GetValue().GetFields()["filter_config"].GetStructValue()
						fields := config.GetFields()["value"].GetStructValue().GetFields()
						if fields["mode"].GetStringValue() == string(tcpOriginalDst) {
							if fields["dns"] != nil {
								t.Fatal("ORIGINAL_DST policy must omit DNS settings")
							}
							continue
						}
						found = true
						dns := fields["dns"].GetStructValue().GetFields()
						if dns["resolver"].GetStringValue() != DNSCacheName ||
							dns["max_hosts"].GetNumberValue() != float64(tc.hosts) ||
							dns["max_pending_requests"].GetNumberValue() != float64(tc.pending) {
							t.Fatalf("DNS limits were not propagated: %v", dns)
						}
					}
				}
			}
			if !found {
				t.Fatal("missing DNS-enabled TCP policy filter")
			}
		})
	}
}

func TestEgressAuthorizationCacheIdentity(t *testing.T) {
	name := func(cidrs ...string) any {
		return (&resourceBuilder{egressAuthorization: &configv1.EgressAuthorization{DeniedCidrs: cidrs}}).rustDNSSettings()["resolver"]
	}
	if name("192.0.2.1/24", "2001:db8::/64") != name("2001:db8::1/64", "192.0.2.0/24", "192.0.2.0/24") {
		t.Fatal("equivalent restrictions must reuse the cache")
	}
	if name("192.0.2.0/24") != name("192.0.3.0/24") || name() != DNSCacheName {
		t.Fatal("authorization update changed cache identity")
	}
	if name("127.0.0.0/8") != name() {
		t.Fatal("repeating a built-in restriction changes the cache")
	}
	_, err := Build(Inputs{
		Gateway:             testGateway(nil),
		TrustDomain:         "cluster.local",
		EgressAuthorization: &configv1.EgressAuthorization{DeniedCidrs: []string{"invalid"}},
	})
	if err == nil {
		t.Fatal("accepted invalid CIDR")
	}
}
