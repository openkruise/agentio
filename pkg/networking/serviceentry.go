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
	"maps"
	"slices"
	"strconv"
	"strings"

	xdsmatcher "github.com/cncf/xds/go/xds/type/matcher/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	matching "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	skip "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/matcher/action/v3"
	common "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	httpstate "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	input "github.com/envoyproxy/go-control-plane/envoy/extensions/matching/common_inputs/network/v3"
	matcher "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/proto"

	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
)

const (
	serviceEntryDenyChain = "service-entry-deny"
	serviceEntryTCPChain  = "service-entry-tcp"
)

func (b *resourceBuilder) internalChainMatcher(config effectiveConfig, passthrough string) *xdsmatcher.Matcher {
	if features.EnableSNITrafficPolicy {
		return b.protocolMatcher(
			toMatcher(b.sniTrafficPolicyMatcher(config.gateway.GetTlsTermination().GetExcludeHosts(), passthrough)),
		)
	}
	routing := b.protocolMatcher(b.toChain(passthrough))
	if termination := config.gateway.GetTlsTermination(); termination != nil {
		routing = b.staticSNIMatcher(termination, passthrough)
	}
	// The Rust listener still validates TLS when SNI policy evaluation is disabled.
	return exactMatcher(
		typedExtension("tls-action", b.pack(&input.FilterStateInput{Key: tlsActionKey})),
		map[string]*xdsmatcher.Matcher_OnMatch{"deny": b.toChain(sniDenyChain)},
		toMatcher(routing),
	)
}

// Each address accepts the union of names from entries sharing that endpoint.
// Matching an address never bypasses the existing TLS policy decision.
func (b *resourceBuilder) bindServiceEntryEndpoints(
	l *listener.Listener,
	config effectiveConfig,
	manager *hcm.HttpConnectionManager,
	terminated bool,
) error {
	hostsByIP := make(map[string][]string)
	for _, entry := range config.gateway.GetServiceEntries() {
		for _, endpoint := range entry.GetEndpoints() {
			hostsByIP[endpoint.GetAddress()] = append(hostsByIP[endpoint.GetAddress()], entry.GetHosts()...)
		}
	}
	if len(hostsByIP) == 0 {
		return nil
	}
	if terminated {
		l.FilterChains = append(l.FilterChains, &listener.FilterChain{
			Name: serviceEntryTCPChain,
			Filters: b.applicationTCPFilters(config, []*listener.Filter{
				outerTLSIdentityFilter,
				b.tcpPolicyFilter(tcpOriginalDst),
			}, TLSEndpointOriginate, config.gateway.GetTcp()),
		})
	}
	addresses := make(map[string]*xdsmatcher.Matcher_OnMatch, len(hostsByIP))
	for _, ip := range slices.Sorted(maps.Keys(hostsByIP)) {
		hosts := hostsByIP[ip]
		slices.Sort(hosts)
		name := "service-entry|" + ip
		httpManager, err := b.serviceEntryHCM(manager, hosts, terminated)
		if err != nil {
			return fmt.Errorf("ServiceEntry host guard for %s: %w", ip, err)
		}
		l.FilterChains = append(l.FilterChains, &listener.FilterChain{
			Name: name + "|http",
			Filters: []*listener.Filter{
				networkFilter(
					"envoy.filters.network.http_connection_manager",
					b.pack(httpManager),
				),
			},
		})
		httpMatch := b.toChain(name + "|http")
		http := exactMatcher(applicationProtocolInput, map[string]*xdsmatcher.Matcher_OnMatch{
			"'h2c'":      httpMatch,
			"'http/1.0'": httpMatch,
			"'http/1.1'": httpMatch,
		}, b.toChain(serviceEntryDenyChain))
		if terminated {
			// Non-HTTP bytes keep the TLS identity and original destination chosen upstream.
			http.OnNoMatch = b.toChain(serviceEntryTCPChain)
			addresses[ip] = toMatcher(http)
			continue
		}
		domains := make([]string, 0, len(hosts)*2)
		for _, host := range hosts {
			domains = append(domains, host, host+".")
		}
		sni := &xdsmatcher.ServerNameMatcher{DomainMatchers: []*xdsmatcher.ServerNameMatcher_DomainMatcher{{
			Domains: domains,
			OnMatch: toMatcher(b.internalChainMatcher(config, forwardTCPChain)),
		}}}
		binding := &xdsmatcher.Matcher{
			MatcherType: &xdsmatcher.Matcher_MatcherTree_{MatcherTree: &xdsmatcher.Matcher_MatcherTree{
				Input:    serverNameInput,
				TreeType: &xdsmatcher.Matcher_MatcherTree_CustomMatch{CustomMatch: typedExtension("sni", b.pack(sni))},
			}},
			OnNoMatch: b.toChain(serviceEntryDenyChain),
		}
		addresses[ip] = toMatcher(
			exactMatcher(
				transportProtocolInput,
				map[string]*xdsmatcher.Matcher_OnMatch{"tls": toMatcher(binding)},
				toMatcher(http),
			),
		)
	}
	l.FilterChains = append(l.FilterChains, b.buildTCPDenyChain(serviceEntryDenyChain, "service_entry_denied"))
	l.FilterChainMatcher = exactMatcher(
		typedExtension("destination-ip", b.pack(&input.DestinationIPInput{})),
		addresses,
		toMatcher(l.FilterChainMatcher),
	)
	return nil
}

func (b *resourceBuilder) serviceEntryTarget() *common.FilterStateValue {
	return &common.FilterStateValue{
		Key:        &common.FilterStateValue_ObjectKey{ObjectKey: model.FilterStateRouteUpstream},
		FactoryKey: "envoy.string",
		Value:      &common.FilterStateValue_FormatString{FormatString: formatString("%DOWNSTREAM_LOCAL_ADDRESS%")},
	}
}

func (b *resourceBuilder) serviceEntryHCM(
	manager *hcm.HttpConnectionManager,
	hosts []string,
	terminated bool,
) (*hcm.HttpConnectionManager, error) {
	manager = proto.Clone(manager).(*hcm.HttpConnectionManager)
	if terminated {
		for i, filter := range manager.HttpFilters {
			if filter.GetName() == connectProxyTLSIdentityFilter {
				manager.HttpFilters[i] = buildConnectProxyTLSIdentityHTTPFilter(
					"%DOWNSTREAM_LOCAL_ADDRESS%",
				)
			}
		}
	}
	names := make([]string, 0, len(hosts)*2)
	for _, host := range hosts {
		names = append(names, strconv.Quote(host), strconv.Quote(host+"."))
	}
	hostMismatch := fmt.Sprintf(
		"request.method != 'CONNECT' && !(request.host.split(':')[0].lowerAscii() in [%s])", strings.Join(names, ","),
	)
	expr, err := parseCEL(hostMismatch)
	if err != nil {
		return nil, err
	}
	guard := buildHTTPDenyFilter(
		"agentio.service_entry_host", "deny-service-entry-host-mismatch", expr,
	)
	target := httpFilter(
		"agentio.endpoint_upstream",
		b.pack(&httpstate.Config{OnRequestHeaders: []*common.FilterStateValue{b.serviceEntryTarget()}}),
	)
	// Application CONNECT names the tunnel target, not the intercepted proxy.
	target = b.skipHTTPFilter(target, b.connectMethodPredicate())
	manager.HttpFilters = append([]*hcm.HttpFilter{guard, target}, manager.HttpFilters...)
	return manager, nil
}

func (b *resourceBuilder) skipHTTPFilter(
	f *hcm.HttpFilter,
	predicate *xdsmatcher.Matcher_MatcherList_Predicate,
) *hcm.HttpFilter {
	return httpFilter(f.Name, b.pack(&matching.ExtensionWithMatcher{
		ExtensionConfig: typedCoreExtension("envoy.filters.http.set_filter_state", f.GetTypedConfig()),
		XdsMatcher: &xdsmatcher.Matcher{
			MatcherType: &xdsmatcher.Matcher_MatcherList_{MatcherList: &xdsmatcher.Matcher_MatcherList{
				Matchers: []*xdsmatcher.Matcher_MatcherList_FieldMatcher{{
					Predicate: predicate,
					OnMatch: &xdsmatcher.Matcher_OnMatch{OnMatch: &xdsmatcher.Matcher_OnMatch_Action{
						Action: typedExtension("skip", b.pack(&skip.SkipFilter{})),
					}},
				}},
			}},
		},
	}))
}

func (b *resourceBuilder) connectMethodPredicate() *xdsmatcher.Matcher_MatcherList_Predicate {
	return &xdsmatcher.Matcher_MatcherList_Predicate{
		MatchType: &xdsmatcher.Matcher_MatcherList_Predicate_SinglePredicate_{
			SinglePredicate: &xdsmatcher.Matcher_MatcherList_Predicate_SinglePredicate{
				Input: typedExtension(
					"request-headers",
					b.pack(&matcher.HttpRequestHeaderMatchInput{HeaderName: ":method"}),
				),
				Matcher: &xdsmatcher.Matcher_MatcherList_Predicate_SinglePredicate_ValueMatch{
					ValueMatch: &xdsmatcher.StringMatcher{
						MatchPattern: &xdsmatcher.StringMatcher_Exact{Exact: "CONNECT"},
					},
				},
			},
		},
	}
}
