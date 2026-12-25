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

package policy

import (
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
)

type countingPeerIndex[T any] struct {
	krt.Index[string, T]
	lookups int
}

func (i *countingPeerIndex[T]) Lookup(key string) []T {
	i.lookups++
	return i.Index.Lookup(key)
}

func TestWorkloadPeerCacheScope(t *testing.T) {
	inputs := testTrafficPolicyInputs("root", nil, nil, nil, nil)
	index := &countingPeerIndex[*corev1.Pod]{Index: inputs.PodsByNamespace}
	inputs.PodsByNamespace = index
	var cache workloadPeerCache
	for _, ref := range []agentsv1alpha1.TrafficPolicyWorkloadRef{
		{Namespace: "a", Selector: map[string]string{"role": "api", "app": "one"}},
		{Namespace: "a", Selector: map[string]string{"app": "one", "role": "api"}},
		{Namespace: "b", Selector: map[string]string{"role": "api", "app": "one"}},
		{Namespace: "a", Selector: map[string]string{"role": "api", "app": "two"}},
	} {
		cache.resolve(krt.TestingDummyContext{}, &ref, inputs)
	}
	if index.lookups != 3 {
		t.Fatalf("got %d lookups for three distinct empty selections", index.lookups)
	}
}

func TestWorkloadPeerSharesNativeAddresses(t *testing.T) {
	pods := krt.NewStaticCollection(nil, []*corev1.Pod{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "api"},
		Status:     corev1.PodStatus{PodIPs: []corev1.PodIP{{IP: "10.0.0.1"}, {IP: "invalid"}}},
	}}, krt.WithStop(t.Context().Done()))
	dnsIP := netip.MustParseAddr("2001:db8::1")
	inputs := testTrafficPolicyInputs("root", nil, nil, pods, func(string) []netip.Addr {
		return []netip.Addr{{}, dnsIP}
	})
	peer := agentsv1alpha1.TrafficPolicyPeer{Workload: &agentsv1alpha1.TrafficPolicyWorkloadRef{Namespace: "ns"}}
	rules := model.TrafficPolicyRules{
		Ingress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{
			{Action: agentsv1alpha1.RuleActionAllow, From: []agentsv1alpha1.TrafficPolicyPeer{peer}},
		}},
		Egress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{
			{Action: agentsv1alpha1.RuleActionAllow, To: []agentsv1alpha1.TrafficPolicyPeer{peer}},
			{
				Action: agentsv1alpha1.RuleActionReject,
				To:     []agentsv1alpha1.TrafficPolicyPeer{peer, {CIDR: "192.0.2.0/24"}},
			},
			{
				Action: agentsv1alpha1.RuleActionAllow,
				To:     []agentsv1alpha1.TrafficPolicyPeer{peer, {FQDN: "api.example"}},
			},
		}},
	}
	p, err := CompileTrafficPolicyRules(krt.TestingDummyContext{}, rules, "ns", inputs)
	if err != nil {
		t.Fatal(err)
	}
	src := p.Ingress.Rules[0].Match.SourceIps
	dst := p.Egress.Rules[0].Match.DestinationIps
	if len(src) != 1 || len(dst) != 1 || &src[0] != &dst[0] {
		t.Fatal("single-peer rules did not share the workload address slice")
	}
	// The skipped invalid IP leaves spare capacity. Appending to the shared
	// slice would let one mixed rule overwrite the other rule's second peer.
	for i, want := range []*securityv1.TrafficPolicy_Address{
		{Address: []byte{192, 0, 2, 0}, Length: 24},
		{Address: dnsIP.AsSlice(), Length: 128},
	} {
		got := p.Egress.Rules[i+1].Match.DestinationIps
		if len(got) != 2 || got[0] != src[0] || !proto.Equal(got[1], want) {
			t.Fatalf("mixed rule %d addresses = %v, want shared workload address followed by %v", i, got, want)
		}
	}
}

func TestWorkloadPeerDependencies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop := t.Context().Done()
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "a", Labels: map[string]string{"role": "api"}},
			Status:     corev1.PodStatus{PodIP: "10.0.0.1"},
		}
		pods := krt.NewMutableCollection(nil, []*corev1.Pod{pod}, krt.WithStop(stop))
		inputs := testTrafficPolicyInputs("root", nil, nil, pods.AsCollection(), nil)
		index := &countingPeerIndex[*corev1.Pod]{Index: inputs.PodsByNamespace}
		inputs.PodsByNamespace = index
		peer := func() []agentsv1alpha1.TrafficPolicyPeer {
			return []agentsv1alpha1.TrafficPolicyPeer{{Workload: &agentsv1alpha1.TrafficPolicyWorkloadRef{
				Namespace: "ns",
				Selector:  map[string]string{"role": "api"},
			}}}
		}
		source := model.TrafficPolicy{
			Name:      "api",
			Namespace: "ns",
			Spec: agentsv1alpha1.TrafficPolicySpec{
				Ingress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{
					{Action: agentsv1alpha1.RuleActionReject, From: peer()},
					{Action: agentsv1alpha1.RuleActionAllow, From: peer()},
				}},
				Egress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{
					{Action: agentsv1alpha1.RuleActionReject, To: peer()},
					{Action: agentsv1alpha1.RuleActionAllow, To: peer()},
				}},
			},
		}
		check := peerChecker(t, source, inputs, &index.lookups)
		check(1, "10.0.0.1")
		pod = pod.DeepCopy()
		pod.Annotations = map[string]string{"change": "true"}
		pod.Labels["unrelated"] = "yes"
		pod.Status.Phase = corev1.PodFailed
		pods.UpdateObject(pod)
		check(1, "10.0.0.1")
		pod = pod.DeepCopy()
		pod.Status.PodIPs = []corev1.PodIP{{IP: "10.0.0.2"}, {IP: "2001:db8::1"}}
		pods.UpdateObject(pod)
		check(2, "10.0.0.2", "2001:db8::1")
		pod = pod.DeepCopy()
		pod.Labels["role"] = "other"
		pods.UpdateObject(pod)
		check(3)
		pod = pod.DeepCopy()
		pod.Labels["role"] = "api"
		pods.UpdateObject(pod)
		check(4, "10.0.0.2", "2001:db8::1")
		pods.DeleteObject("ns/a")
		check(5)
		pods.UpdateObject(pod)
		check(6, "10.0.0.2", "2001:db8::1")
	})
}

func TestServicePeerCacheEmptyResult(t *testing.T) {
	services := krt.NewStaticCollection(nil, []*corev1.Service{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "api"},
			Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "db"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.2"},
		},
	}, krt.WithStop(t.Context().Done()))
	inputs := testTrafficPolicyInputs("root", services, nil, nil, nil)
	index := &countingPeerIndex[*discoveryv1.EndpointSlice]{Index: inputs.EndpointSlicesByService}
	inputs.EndpointSlicesByService = index
	cache := make(servicePeerCache)
	ctx := krt.TestingDummyContext{}
	api := &agentsv1alpha1.TrafficPolicyServiceRef{Name: "api"}
	db := &agentsv1alpha1.TrafficPolicyServiceRef{Name: "db"}
	for range 2 {
		if got := cache.resolve(ctx, api, "ns", inputs); len(got) != 0 {
			t.Fatalf("expected no api addresses, got %v", got)
		}
		if got := cache.resolve(ctx, db, "ns", inputs); len(got) != 1 {
			t.Fatalf("expected one db address, got %v", got)
		}
	}
	if index.lookups != 2 {
		t.Fatalf("got %d endpoint lookups, want one per Service", index.lookups)
	}
}

func TestServicePeerSnapshotPerCompilation(t *testing.T) {
	stop := krt.WithStop(t.Context().Done())
	services := krt.NewStaticCollection(nil, []*corev1.Service{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "api"},
	}}, stop)
	part := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns",
			Name:      "part",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "api"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.1"}}},
	}
	parts := krt.NewMutableCollection(nil, []*discoveryv1.EndpointSlice{part}, stop)
	// Resolve the extra peer between Service lookups to force a mid-compilation update.
	inputs := testTrafficPolicyInputs("root", services, parts.AsCollection(), nil, func(string) []netip.Addr {
		next := part.DeepCopy()
		next.Endpoints[0].Addresses[0] = "10.1.0.2"
		parts.UpdateObject(next)
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	})
	api := agentsv1alpha1.TrafficPolicyPeer{Service: &agentsv1alpha1.TrafficPolicyServiceRef{Name: "api"}}
	rules := model.TrafficPolicyRules{
		Egress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{
			{Action: agentsv1alpha1.RuleActionReject, To: []agentsv1alpha1.TrafficPolicyPeer{api}},
			{
				Action: agentsv1alpha1.RuleActionAllow,
				To: []agentsv1alpha1.TrafficPolicyPeer{
					{FQDN: "other.example"},
					{Service: &agentsv1alpha1.TrafficPolicyServiceRef{Namespace: "ns", Name: "api"}},
				},
			},
		}},
	}
	for _, want := range []string{"10.1.0.1", "10.1.0.2"} {
		compiled, err := CompileTrafficPolicyRules(krt.TestingDummyContext{}, rules, "ns", inputs)
		if err != nil {
			t.Fatal(err)
		}
		first := compiled.Egress.Rules[0].Match.DestinationIps
		second := compiled.Egress.Rules[1].Match.DestinationIps
		if len(first) != 1 || len(second) != 2 || first[0] != second[1] {
			t.Fatalf("expected both rules to share %s, got %v and %v", want, first, second)
		}
		if ip, _ := netip.AddrFromSlice(first[0].Address); ip.String() != want {
			t.Fatalf("got %s, want %s", ip, want)
		}
	}
}

func TestServicePeerDependencies(t *testing.T) {
	for _, name := range []string{"api", "*"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testServicePeerDependencies(t, name)
			})
		})
	}
}

func testServicePeerDependencies(t *testing.T, name string) {
	stop := t.Context().Done()
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "api"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.1"},
	}
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns",
			Name:      "part",
			Labels: map[string]string{
				discoveryv1.LabelServiceName: "api",
			},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.1"}}},
	}
	services := krt.NewMutableCollection(nil, []*corev1.Service{service}, krt.WithStop(stop))
	parts := krt.NewMutableCollection(nil, []*discoveryv1.EndpointSlice{slice}, krt.WithStop(stop))
	inputs := testTrafficPolicyInputs("root", services.AsCollection(), parts.AsCollection(), nil, nil)
	index := &countingPeerIndex[*discoveryv1.EndpointSlice]{Index: inputs.EndpointSlicesByService}
	inputs.EndpointSlicesByService = index
	from := &agentsv1alpha1.TrafficPolicyServiceRef{Name: name}
	to := &agentsv1alpha1.TrafficPolicyServiceRef{Name: name, Namespace: "ns"}
	if name == "*" {
		from.Name = ""
	}
	src := model.TrafficPolicy{
		Name:      "policy",
		Namespace: "ns",
		Spec: agentsv1alpha1.TrafficPolicySpec{
			Ingress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{{
				Action: agentsv1alpha1.RuleActionAllow,
				From:   []agentsv1alpha1.TrafficPolicyPeer{{Service: from}},
			}}},
			Egress: &agentsv1alpha1.TrafficPolicyDirection{Rules: []agentsv1alpha1.TrafficPolicyRule{{
				Action: agentsv1alpha1.RuleActionAllow,
				To:     []agentsv1alpha1.TrafficPolicyPeer{{Service: to}},
			}}},
		},
	}
	// Both directions share one lookup per compilation.
	check := peerChecker(t, src, inputs, &index.lookups)
	check(1, "10.0.0.1", "10.1.0.1")
	service = service.DeepCopy()
	service.Annotations = map[string]string{"change": "yes"}
	services.UpdateObject(service)
	slice = slice.DeepCopy()
	slice.Endpoints[0].Conditions.Ready = new(false)
	slice.Ports = []discoveryv1.EndpointPort{{Port: new(int32(80))}}
	parts.UpdateObject(slice)
	check(1, "10.0.0.1", "10.1.0.1")
	slice = slice.DeepCopy()
	slice.Endpoints[0].Addresses[0] = "10.1.0.2"
	parts.UpdateObject(slice)
	check(2, "10.0.0.1", "10.1.0.2")
	slice = slice.DeepCopy()
	slice.Labels[discoveryv1.LabelServiceName] = "other"
	parts.UpdateObject(slice)
	check(3, "10.0.0.1")
	slice = slice.DeepCopy()
	slice.Labels[discoveryv1.LabelServiceName] = "api"
	parts.UpdateObject(slice)
	check(4, "10.0.0.1", "10.1.0.2")
	services.DeleteObject("ns/api")
	check(4)
	service = service.DeepCopy()
	service.Spec.ClusterIP = corev1.ClusterIPNone
	services.UpdateObject(service)
	check(5, "10.1.0.2")
	parts.DeleteObject("ns/part")
	check(6)
	slice = slice.DeepCopy()
	slice.AddressType = discoveryv1.AddressTypeFQDN
	parts.UpdateObject(slice)
	check(7)
}

func TestServicePeerNamespace(t *testing.T) {
	services := krt.NewStaticCollection(nil, []*corev1.Service{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "api"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.1"},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "db"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.2"},
		},
	}, krt.WithStop(t.Context().Done()))
	inputs := testTrafficPolicyInputs("root", services, nil, nil, nil)
	cache := make(servicePeerCache)
	for _, tc := range []struct {
		ref  agentsv1alpha1.TrafficPolicyServiceRef
		want string
	}{
		{agentsv1alpha1.TrafficPolicyServiceRef{Name: "api"}, ""},
		{agentsv1alpha1.TrafficPolicyServiceRef{Namespace: "other", Name: "api"}, "10.0.0.1"},
		{agentsv1alpha1.TrafficPolicyServiceRef{Name: "db"}, "10.0.0.2"},
	} {
		got := cache.resolve(krt.TestingDummyContext{}, &tc.ref, "ns", inputs)
		if tc.want == "" && len(got) == 0 {
			continue
		}
		if len(got) != 1 {
			t.Fatalf("peer %v got %v, want %q", tc.ref, got, tc.want)
		}
		if ip, _ := netip.AddrFromSlice(got[0].Address); ip.String() != tc.want {
			t.Fatalf("peer %v got %v, want %q", tc.ref, ip, tc.want)
		}
	}
}

func peerChecker(
	t *testing.T,
	source model.TrafficPolicy,
	inputs TrafficPolicyInputs,
	lookupCount *int,
) func(int, ...string) {
	t.Helper()
	stop := t.Context().Done()
	sources := krt.NewStaticCollection(nil, []model.TrafficPolicy{source}, krt.WithStop(stop))
	compiled := krt.NewCollection(
		sources,
		func(ctx krt.HandlerContext, src model.TrafficPolicy) *CompiledTrafficPolicy {
			p, err := CompileTrafficPolicy(ctx, src, inputs)
			if err != nil {
				t.Error(err)
			}
			return p
		},
		krt.WithStop(stop),
	)
	if !compiled.WaitUntilSynced(stop) {
		t.Fatal("policy did not sync")
	}
	return func(lookups int, ips ...string) {
		t.Helper()
		synctest.Wait()
		if *lookupCount != lookups {
			t.Fatalf("got %d index lookups, want %d", *lookupCount, lookups)
		}
		p := compiled.List()[0].Policy
		for _, direction := range []*securityv1.TrafficPolicy_RuleSet{p.Ingress, p.Egress} {
			if len(ips) == 0 {
				if direction == nil || len(direction.Rules) != 0 {
					t.Fatalf("expected empty default-deny direction, got %v", direction)
				}
				continue
			}
			if len(direction.Rules) != len(source.Spec.Ingress.Rules) {
				t.Fatalf("missing rules: %v", direction)
			}
			for _, rule := range direction.Rules {
				got := rule.Match.SourceIps
				if direction == p.Egress {
					got = rule.Match.DestinationIps
				}
				if len(got) != len(ips) {
					t.Fatalf("got %v, want %v", got, ips)
				}
				for i, ip := range ips {
					if addr, _ := netip.AddrFromSlice(got[i].Address); addr.String() != ip {
						t.Fatalf("got %v, want %v", addr, ip)
					}
				}
			}
		}
	}
}

func TestTrafficPolicyPeerOrdering(t *testing.T) {
	opts := []krt.CollectionOption{krt.WithStop(t.Context().Done())}
	pods := krt.NewMutableCollection[*corev1.Pod](nil, nil, opts...)
	services := krt.NewMutableCollection[*corev1.Service](nil, nil, opts...)
	endpointSlices := krt.NewMutableCollection[*discoveryv1.EndpointSlice](nil, nil, opts...)
	var want []*securityv1.TrafficPolicy_Address
	addExpected := func(ip string) {
		want = append(want, &securityv1.TrafficPolicy_Address{Address: netip.MustParseAddr(ip).AsSlice(), Length: 32})
	}
	// Multiple objects exercise all three unordered index lookups independently.
	for i := range 8 {
		name := fmt.Sprintf("peer-%d", i)
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		pods.UpdateObject(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name},
			Status:     corev1.PodStatus{PodIP: ip},
		})
		addExpected(ip)
		services.UpdateObject(&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name},
			Spec:       corev1.ServiceSpec{ClusterIP: fmt.Sprintf("10.1.0.%d", i+1)},
		})
		endpointSlices.UpdateObject(&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ns",
				Name:      name,
				Labels:    map[string]string{discoveryv1.LabelServiceName: "peer-0"},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{fmt.Sprintf("10.2.0.%d", i+1)}}},
		})
	}
	addExpected("10.1.0.1")
	for i := range 8 {
		addExpected(fmt.Sprintf("10.2.0.%d", i+1))
	}
	for i := 1; i < 8; i++ {
		addExpected(fmt.Sprintf("10.1.0.%d", i+1))
	}
	source := model.TrafficPolicy{
		Name:      "peers",
		Namespace: "ns",
		Spec: agentsv1alpha1.TrafficPolicySpec{Egress: &agentsv1alpha1.TrafficPolicyDirection{
			Rules: []agentsv1alpha1.TrafficPolicyRule{{Action: agentsv1alpha1.RuleActionAllow,
				To: []agentsv1alpha1.TrafficPolicyPeer{
					{Workload: &agentsv1alpha1.TrafficPolicyWorkloadRef{Namespace: "ns"}},
					{Service: &agentsv1alpha1.TrafficPolicyServiceRef{Name: "*"}},
				},
			}},
		}},
	}
	inputs := testTrafficPolicyInputs(
		"root",
		services.AsCollection(),
		endpointSlices.AsCollection(),
		pods.AsCollection(),
		nil,
	)
	// Unchanged inputs must retain the same wire ordering on every recomputation.
	for range 32 {
		compiled, err := CompileTrafficPolicy(krt.TestingDummyContext{}, source, inputs)
		if err != nil {
			t.Fatal(err)
		}
		got := compiled.Policy.GetEgress().GetRules()[0].GetMatch()
		expected := &securityv1.TrafficPolicy_Match{DestinationIps: want}
		if !proto.Equal(got, expected) {
			t.Fatalf("peer ordering changed: got %v, want %v", got, expected)
		}
	}
}
