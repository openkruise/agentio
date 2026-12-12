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
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"

	configv1 "github.com/openkruise/agentio/api/config/v1"

	udpatypev1 "github.com/cncf/xds/go/udpa/type/v1"
	xdsmatcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	setstatecommonv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/common/set_filter_state/v3"
	setstatehttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	matchinginputv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/matching/common_inputs/network/v3"

	"github.com/openkruise/agentio/pkg/model"
)

func connectAuthorityStates(t *testing.T, listener *listenerv3.Listener) map[string]*setstatecommonv3.FilterStateValue {
	t.Helper()
	states := map[string]*setstatecommonv3.FilterStateValue{}
	for _, filter := range findHCM(t, listener).GetHttpFilters() {
		if filter.GetName() != "connect_authority" && filter.GetName() != "agentio.connect_authority" {
			continue
		}
		config := &setstatehttpv3.Config{}
		if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
			t.Fatal(err)
		}
		for _, state := range config.GetOnRequestHeaders() {
			states[state.GetObjectKey()] = state
		}
	}
	return states
}

func TestStaticSNIOverlapExcludesWin(t *testing.T) {
	config := &configv1.TlsTerminationConfig{
		IncludeHosts: []string{"same.test", "SAME.test", "*.overlap.test", "include.test", "include.test"},
		ExcludeHosts: []string{"same.test", "same.test", "*.overlap.test", "*.overlap.test"},
	}
	before := proto.Clone(config)
	b := &resourceBuilder{}
	matcher := b.staticSNIMatcher(config, forwardTCPChain)
	if b.err != nil {
		t.Fatal(b.err)
	}
	domains := &xdsmatcherv3.ServerNameMatcher{}
	if err := matcher.GetMatcherTree().GetCustomMatch().GetTypedConfig().UnmarshalTo(domains); err != nil {
		t.Fatal(err)
	}
	if len(domains.DomainMatchers) != 2 {
		t.Fatal(domains)
	}
	if !reflect.DeepEqual(domains.DomainMatchers[0].Domains, []string{"same.test", "*.overlap.test"}) ||
		domains.DomainMatchers[0].OnMatch.GetAction().GetName() != forwardTCPChain {
		t.Fatal(domains)
	}
	if !reflect.DeepEqual(domains.DomainMatchers[1].Domains, []string{"include.test"}) ||
		domains.DomainMatchers[1].OnMatch.GetAction().GetName() != tlsTerminateChain {
		t.Fatal(domains)
	}
	if matcher.OnNoMatch.GetMatcher() == nil {
		t.Fatal("protocol fallback lost")
	}
	if !proto.Equal(config, before) {
		t.Fatal("input configuration mutated")
	}
}

func TestNativeSNIExclusionsOnlyOverrideTermination(t *testing.T) {
	resources := buildCompleteGatewayGraph(t)
	listeners := messagesOf(
		t,
		resources,
		model.ListenerType,
		func() *listenerv3.Listener { return &listenerv3.Listener{} },
	)
	internal := listeners[MainInternal]
	module := &udpatypev1.TypedStruct{}
	if err := internal.ListenerFilters[len(internal.ListenerFilters)-1].GetTypedConfig().
		UnmarshalTo(module); err != nil {
		t.Fatal(err)
	}
	settings := module.Value.Fields["filter_config"].GetStructValue().Fields["value"].GetStructValue()
	if _, found := settings.Fields["tls_exclusions"]; found {
		t.Fatal("SNI policy module must not receive gateway exclusions")
	}
	decision := routingMatcher(internal).GetMatcherTree().GetExactMatchMap().GetMap()["tls"].GetMatcher()
	input := &matchinginputv3.FilterStateInput{}
	if err := decision.GetMatcherTree().GetInput().GetTypedConfig().UnmarshalTo(input); err != nil {
		t.Fatal(err)
	}
	if input.Key != tlsActionKey {
		t.Fatal("routing must consume the policy decision")
	}
	actions := decision.GetMatcherTree().GetExactMatchMap().GetMap()
	for action, chain := range map[string]string{
		"deny":        sniDenyChain,
		"passthrough": forwardTLSChain,
		"fallthrough": forwardTCPChain,
	} {
		if actions[action].GetAction().GetName() != chain {
			t.Fatalf("%s must select %s without consulting exclusions", action, chain)
		}
	}
	exclusions := actions["terminate"].GetMatcher()
	domains := &xdsmatcherv3.ServerNameMatcher{}
	if err := exclusions.GetMatcherTree().GetCustomMatch().GetTypedConfig().UnmarshalTo(domains); err != nil {
		t.Fatal(err)
	}
	if len(domains.DomainMatchers) != 1 ||
		!reflect.DeepEqual(domains.DomainMatchers[0].Domains, []string{"legacy.example.com", "legacy.example.com."}) ||
		domains.DomainMatchers[0].OnMatch.GetAction().GetName() != forwardTLSChain ||
		exclusions.OnNoMatch.GetAction().GetName() != tlsTerminateChain {
		t.Fatal("only excluded termination may switch to TLS passthrough")
	}
}
