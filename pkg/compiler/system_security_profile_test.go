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

package compiler

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
)

func TestSystemSecurityProfile(t *testing.T) {
	t.Run("workload", func(t *testing.T) { testSystemSecurityProfile(t, false) })
	t.Run("sandbox", func(t *testing.T) { testSystemSecurityProfile(t, true) })
}

func systemTCPPolicyAt(t *testing.T, compiler *Compiler) *securityv1.TCPPolicy {
	t.Helper()
	key := model.ResourceKey{TypeURL: model.SecurityProfileType, Name: model.SystemSecurityProfileKey}
	res, ok := currentSnapshot(t, compiler).Get(key)
	if !ok {
		t.Fatal("missing system profile")
	}
	p := new(securityv1.SecurityProfile)
	if err := res.Value.UnmarshalTo(p); err != nil {
		t.Fatal(err)
	}
	profile, err := securityprofile.FromXDS(p, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return profile.TCPPolicy
}

func TestSystemSecurityProfileKeepsWorkloadBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: "epe"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.1"},
		}
		services := krt.NewMutableCollection(nil, []*corev1.Service{svc}, krt.WithStop(t.Context().Done()))
		f := newIncrementalFixture(t, func(in *Inputs) { in.KubernetesServices = services.AsCollection() })
		empty := model.AgentioConfiguration{Value: &configv1.AgentioConfig{}}
		enabled := model.AgentioConfiguration{Value: &configv1.AgentioConfig{
			ProtectedBackends: []*configv1.ProtectedBackend{
				{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name},
			},
		}}
		f.agentioConfig.UpdateObject(empty)
		host := testWorkload("demo", "client", "192.0.2.1")
		f.workloads.UpdateObject(host)
		waitSynced(t, f.compiler)
		synctest.Wait()

		key := model.ResourceKey{TypeURL: model.SecurityProfileType, Name: model.SystemSecurityProfileKey}
		address := model.ResourceKey{TypeURL: model.AddressType, Name: host.UID}
		refs, _ := securityReferencesAt(t, f.compiler, address)
		if len(refs.GetResources()) != 1 || refs.Resources[0].Name != key.Name ||
			refs.Resources[0].Uid != model.SystemSecurityProfileName {
			t.Fatalf("initial system binding = %v", refs)
		}
		if p := systemTCPPolicyAt(t, f.compiler); p == nil || len(p.Rules) != 0 {
			t.Fatalf("expected an empty system TCP policy, got %v", p)
		}
		recorder := newRecorder(f.compiler.Resources())
		for _, step := range []struct {
			change func()
			rules  int
		}{
			{func() { f.agentioConfig.UpdateObject(enabled) }, 1},
			{func() { services.DeleteObject("system/epe") }, 0},
			{func() { services.UpdateObject(svc) }, 1},
			{func() { f.agentioConfig.UpdateObject(empty) }, 0},
		} {
			step.change()
			synctest.Wait()
			if p := systemTCPPolicyAt(t, f.compiler); p == nil || len(p.Rules) != step.rules {
				t.Fatalf("system TCP policy = %v, want %d rules", p, step.rules)
			}
			if got := recorder.names(); !slices.Equal(got, []string{key.TypeURL + "|" + key.Name}) {
				t.Fatalf("expected only the shared profile to change, got %v", got)
			}
			recorder.reset()
		}
	})
}

func testSystemSecurityProfile(t *testing.T, sandboxMode bool) {
	stop := krt.WithStop(t.Context().Done())
	services := krt.NewMutableCollection[*corev1.Service](nil, nil, stop)
	endpoints := krt.NewMutableCollection[*discoveryv1.EndpointSlice](nil, nil, stop)
	f := newIncrementalFixture(t, func(in *Inputs) {
		in.SandboxMode = sandboxMode
		in.RootNamespace = "system"
		in.KubernetesServices = services.AsCollection()
		in.EndpointSlices = endpoints.AsCollection()
	})
	host := testWorkload("ns", "host", "192.0.2.1")
	ordinary := testWorkload("other", "ordinary", "192.0.2.2")
	f.workloads.UpdateObject(host)
	f.workloads.UpdateObject(ordinary)
	if sandboxMode {
		f.sandboxes.UpdateObject(testSandboxForWorkload(host))
	}
	user := model.SecurityProfile{Global: true, UID: "user", Name: "aaa"}
	user.Spec.Priority = new(int32(0))
	f.securityProfiles.UpdateObject(user)
	configure := func(ports ...int32) {
		f.agentioConfig.UpdateObject(model.AgentioConfiguration{Value: &configv1.AgentioConfig{
			ProtectedBackends: []*configv1.ProtectedBackend{
				{Kind: "Service", Namespace: "customer", Name: "epe", AllowPorts: []int32{9002}},
				{Kind: "Service", Namespace: "system", Name: "agentiod", AllowPorts: ports},
				{Kind: "Service", Namespace: "system", Name: "agentiod-crl", AllowPorts: []int32{80}},
			},
		}})
	}
	configure()
	service := func(name, ip string) *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: name},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": name}, ClusterIP: ip},
		}
	}
	// Reference a selectorless Service outside the root namespace by exact name.
	headless := service("epe", corev1.ClusterIPNone)
	headless.Namespace = "customer"
	headless.Spec.Selector = nil
	headless.Spec.Ports = []corev1.ServicePort{{Port: 9002}}
	services.UpdateObject(headless)
	services.UpdateObject(service("epe", "10.0.0.3"))
	external := service("external", "10.0.0.4")
	external.Namespace = "customer"
	services.UpdateObject(external)
	control := service("agentiod", "10.0.0.1")
	control.Spec.ClusterIPs = []string{"10.0.0.1", "fd00::1"}
	control.Spec.Ports = []corev1.ServicePort{
		{Name: "grpc-xds", Port: 15012}, {Name: "https-webhook", Port: 443}, {Name: "http-monitoring", Port: 15014},
	}
	services.UpdateObject(control)
	crl := service("agentiod-crl", "10.0.0.5")
	crl.Spec.ClusterIPs = []string{"10.0.0.5", "fd00::5"}
	crl.Spec.Ports = []corev1.ServicePort{{Name: "http-crl", Port: 80, Protocol: corev1.ProtocolTCP}}
	services.UpdateObject(crl)
	backend := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "system",
			Name:      "agentiod-1",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "agentiod"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.1"}}},
	}
	endpoints.UpdateObject(backend)
	crlBackend := backend.DeepCopy()
	crlBackend.Name = "agentiod-crl-1"
	crlBackend.Labels[discoveryv1.LabelServiceName] = crl.Name
	crlBackend.Ports = []discoveryv1.EndpointPort{{Name: new("http-crl"), Port: new(int32(15018))}}
	crlBackend.Endpoints = append(crlBackend.Endpoints, discoveryv1.Endpoint{Addresses: []string{"10.1.0.6"}})
	endpoints.UpdateObject(crlBackend)
	epe := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: headless.Namespace,
			Name:      "epe-1",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "epe"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.1.0.2"},
			Conditions: discoveryv1.EndpointConditions{Ready: new(false)},
		}},
	}
	endpoints.UpdateObject(epe)
	waitSynced(t, f.compiler)
	key := model.ResourceKey{TypeURL: model.SecurityProfileType, Name: model.SystemSecurityProfileKey}
	address := model.ResourceKey{TypeURL: model.AddressType, Name: host.UID}
	current := func() *securityv1.TCPPolicy { return systemTCPPolicyAt(t, f.compiler) }
	testutil.Eventually(t, func() bool {
		refs, _ := securityReferencesAt(t, f.compiler, address)
		otherKey := model.ResourceKey{TypeURL: model.AddressType, Name: ordinary.UID}
		other, _ := securityReferencesAt(t, f.compiler, otherKey)
		rules := current().GetRules()
		return len(refs.GetResources()) == 2 && refs.Resources[0].Name == key.Name &&
			refs.Resources[1].Name == user.ResourceName() &&
			len(other.GetResources()) == 2 && other.Resources[0].Name == key.Name &&
			other.Resources[1].Name == user.ResourceName() &&
			len(rules) == 2 && len(rules[1].Match) == 1 && len(rules[1].Match[0].Cidrs) == 7
	}, "all Workloads bind the system profile before priority-zero user profiles")
	rules := current().Rules
	for _, target := range []string{"10.0.0.5:80", "[fd00::5]:80"} {
		if allow, index := policy.MatchTCPRules(rules, netip.MustParseAddrPort(target)); !allow || index != 0 {
			t.Errorf("%s must explicitly match the first allow rule", target)
		}
	}
	for target, wantAllow := range map[string]bool{
		"10.1.0.2:9002":   false,
		"10.1.0.2:65535":  false,
		"10.0.0.1:443":    false,
		"[fd00::1]:443":   false,
		"10.0.0.1:15014":  false,
		"10.1.0.1:15017":  false,
		"10.1.0.1:15014":  false,
		"10.0.0.1:15012":  false,
		"10.0.0.1:15017":  false,
		"10.1.0.1:443":    false,
		"10.1.0.1:15012":  false,
		"10.1.0.1:15018":  false,
		"10.0.0.1:80":     false,
		"10.0.0.5:443":    false,
		"[fd00::5]:15018": false,
		"10.1.0.6:80":     false,
		"10.1.0.6:15018":  false,
		"10.0.0.3:9002":   true,
		"10.0.0.4:9002":   true,
	} {
		if allow, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort(target)); allow != wantAllow {
			t.Errorf("%s allowed = %v, want %v", target, allow, wantAllow)
		}
	}
	settle()
	recorder := newRecorder(f.compiler.Resources())
	next := epe.DeepCopy()
	next.Endpoints[0].Addresses = []string{"10.1.0.5"}
	endpoints.UpdateObject(next)
	testutil.Eventually(t, func() bool {
		rules := current().GetRules()
		old, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.1.0.2:9002"))
		replacement, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.1.0.5:9002"))
		return old && !replacement
	}, "EPE IP replacement updates the shared rules")
	settle()
	if got := recorder.names(); !slices.Equal(got, []string{key.TypeURL + "|" + key.Name}) {
		t.Fatalf("unexpected resource changes after scaling: %v", got)
	}
	configure(15014, 443, 443)
	testutil.Eventually(t, func() bool {
		rules := current().GetRules()
		https, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.0.0.1:443"))
		metrics, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("[fd00::1]:15014"))
		pod, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.1.0.1:15014"))
		other, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.0.0.5:443"))
		return https && metrics && !pod && !other
	}, "each exception applies only to the configured Service's ClusterIPs")
	configure(443, 15017)
	testutil.Eventually(t, func() bool {
		rules := current().GetRules()
		https, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.0.0.1:443"))
		crlAllowed, _ := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.0.0.5:80"))
		return !https && crlAllowed && f.compiler.Failures()["SecurityProfile/"+key.Name] != ""
	}, "an undeclared port invalidates only that Service's exceptions")
	configure()
	services.DeleteObject("system/agentiod-crl")
	testutil.Eventually(t, func() bool {
		rules := current().GetRules()
		_, index := policy.MatchTCPRules(rules, netip.MustParseAddrPort("10.0.0.5:80"))
		return len(rules) == 1 && rules[0].Action == securityv1.TCPAction_TCP_ACTION_DENY && index == -1 &&
			f.compiler.Failures()["SecurityProfile/"+key.Name] == ""
	}, "deleting the CRL Service removes its exception")
	services.DeleteObject("system/agentiod")
	endpoints.DeleteObject("customer/epe-1")
	testutil.Eventually(t, func() bool {
		p := current()
		return p != nil && len(p.Rules) == 0
	}, "empty headless Service keeps the binding without a catch-all deny")
}
