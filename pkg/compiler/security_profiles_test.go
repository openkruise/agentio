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
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/extensions/epe/pkg/wiring"
	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
)

func TestSecurityProfileTCPPeerUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop := krt.WithStop(t.Context().Done())
		services := krt.NewMutableCollection[*corev1.Service](nil, nil, stop)
		endpoints := krt.NewMutableCollection[*discoveryv1.EndpointSlice](nil, nil, stop)
		pods := krt.NewMutableCollection[*corev1.Pod](nil, nil, stop)
		f := newIncrementalFixture(t, func(in *Inputs) {
			in.RootNamespace = "system"
			in.KubernetesServices = services.AsCollection()
			in.EndpointSlices = endpoints.AsCollection()
			in.Pods = pods.AsCollection()
		})
		f.workloads.UpdateObject(testWorkload("demo", "client", "192.0.2.1"))
		source := model.SecurityProfile{UID: "uid", Name: "database", Namespace: "demo"}
		if err := json.Unmarshal([]byte(`{"tcpRules":[
			{"name":"allow","action":"Allow","match":[
				{"peers":[{"service":{"name":"db"}},{"workload":{"namespace":"data","selector":{"app":"db"}}}],"ports":[5432]},
				{"peers":[{"fqdn":"db.example.com"}],"ports":[443]}]},
			{"name":"deny-rest","action":"Deny","match":[{}]}
		]}`), &source.Spec); err != nil {
			t.Fatal(err)
		}
		f.securityProfiles.UpdateObject(source)
		waitSynced(t, f.compiler)
		synctest.Wait()
		key := model.ResourceKey{TypeURL: model.SecurityProfileType, Name: source.ResourceName()}
		recorder := newRecorder(f.compiler.Resources())
		check := func(want ...string) {
			t.Helper()
			synctest.Wait()
			res, found := currentSnapshot(t, f.compiler).Get(key)
			if !found {
				t.Fatal("shared profile missing")
			}
			wire := &securityv1.SecurityProfile{}
			if err := res.Value.UnmarshalTo(wire); err != nil {
				t.Fatal(err)
			}
			profile, err := securityprofile.FromXDS(wire, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, target := range []string{
				"10.0.0.1:5432", "10.0.0.2:5432", "10.0.0.3:5432", "[2001:db8::1]:443",
				"10.0.0.1:443", "[2001:db8::1]:5432", "192.0.2.99:5432",
			} {
				allowed, index := profile.TCPMatcher.MatchTCP(netip.MustParseAddrPort(target))
				if index < 0 || allowed != slices.Contains(want, target) {
					t.Fatalf(
						"target %s: allowed=%v index=%d, want allowed %v, policy %v",
						target,
						allowed,
						index,
						want,
						wire.TcpPolicy,
					)
				}
			}
		}
		check()
		services.UpdateObject(&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "db"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.1"},
		})
		check("10.0.0.1:5432")
		endpoints.UpdateObject(&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "demo",
				Name:      "slice",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "db"},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.2"}}},
		})
		check("10.0.0.1:5432", "10.0.0.2:5432")
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "data", Name: "pod", Labels: map[string]string{"app": "db"}},
			Status:     corev1.PodStatus{PodIP: "10.0.0.3"},
		}
		pods.UpdateObject(pod)
		check("10.0.0.1:5432", "10.0.0.2:5432", "10.0.0.3:5432")
		f.setResolved("db.example.com", netip.MustParseAddr("2001:db8::1"))
		check("10.0.0.1:5432", "10.0.0.2:5432", "10.0.0.3:5432", "[2001:db8::1]:443")
		recorder.reset()
		pod = pod.DeepCopy()
		pod.Labels["app"] = "other"
		pods.UpdateObject(pod)
		check("10.0.0.1:5432", "10.0.0.2:5432", "[2001:db8::1]:443")
		if got := recorder.names(); !slices.Equal(got, []string{key.TypeURL + "|" + key.Name}) {
			t.Fatalf("expected only the shared profile update, got %v", got)
		}
		services.DeleteObject("demo/db")
		check("[2001:db8::1]:443")
		f.setResolved("db.example.com")
		check()
	})
}

func TestSecurityProfileJSONPreservesSpecAndSourceIdentity(t *testing.T) {
	cms := krt.NewMutableCollection[*corev1.ConfigMap](nil, nil, krt.WithStop(t.Context().Done()))
	f := newIncrementalFixture(t, func(inputs *Inputs) { inputs.ConfigMaps = cms.AsCollection() })
	source := model.SecurityProfile{UID: "source-uid", Name: "policy", Namespace: "ns"}
	if err := json.Unmarshal(
		[]byte(
			`{"selector":{},"inputs":[{"name":"settings","configMap":{"name":"settings"}},{"name":"empty","inline":{}},{"name":"inline","inline":{"value":"kept"}}],"rules":[{"name":"block","match":[{"domains":["example.com"]}],"actions":{"block":{}}}]}`,
		),
		&source.Spec,
	); err != nil {
		t.Fatal(err)
	}
	f.securityProfiles.UpdateObject(source)
	key := model.ResourceKey{TypeURL: model.SecurityProfileType, Name: source.ResourceName()}
	var initial model.Resource
	testutil.Eventually(t, func() bool {
		var found bool
		initial, found = currentSnapshot(t, f.compiler).Get(key)
		return found
	}, "JSON profile body published independently of inputs")
	wire := &securityv1.SecurityProfile{}
	if err := initial.Value.UnmarshalTo(wire); err != nil {
		t.Fatal(err)
	}
	var document model.HTTPPolicy
	if err := json.Unmarshal(wire.PolicyJson, &document); err != nil {
		t.Fatal(err)
	}
	if initial.XDSName != source.ResourceName() || wire.Name != source.Name || wire.Namespace != source.Namespace ||
		wire.Uid != source.UID ||
		!reflect.DeepEqual(document.Rules, source.Spec.Rules) ||
		!reflect.DeepEqual(document.Inputs, source.Spec.Inputs) {
		t.Fatalf("profile spec or identity changed: %+v", document)
	}
	compiled, err := securityprofile.FromXDS(wire, "", nil)
	if err != nil || !reflect.DeepEqual(compiled.Spec.Inputs, source.Spec.Inputs) {
		t.Fatalf("input declarations did not survive xDS admission: %v", err)
	}
	cms.UpdateObject(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "settings", Namespace: "ns"},
			Data:       map[string]string{"value": "local-to-control-plane"},
		},
	)
	settle()
	current, found := currentSnapshot(t, f.compiler).Get(key)
	if !found || initial.Hash != current.Hash {
		t.Fatal("control-plane ConfigMap changed the opaque profile body")
	}
	source.Spec.Rules = append(source.Spec.Rules, agentsv1alpha1.SecurityRule{Name: "new"})
	f.securityProfiles.UpdateObject(source)
	testutil.Eventually(t, func() bool {
		current, found := currentSnapshot(t, f.compiler).Get(key)
		return found && current.Hash != initial.Hash
	}, "HTTP rule changes update the body even without SNI changes")
}

func TestSecurityProfilePublishesOnlyHTTPView(t *testing.T) {
	f := newIncrementalFixture(t)
	source := model.SecurityProfile{UID: "source-uid", Name: "mixed", Namespace: "ns"}
	if err := json.Unmarshal([]byte(`{
		"selector":{"matchLabels":{"app":"client"}},
		"priority":12,
		"inputs":[{"name":"settings","configMap":{"name":"settings"}}],
		"audit":[{"name":"default","webhook":{"url":"https://audit.example.com"}}],
		"rules":[
			{"name":"tls","match":[{"domains":["tls.example.com"],"ports":[443]}],"actions":{"tls":{"action":"Deny"}}},
			{"name":"http","match":[{"domains":["http.example.com"]}],"actions":{"block":{},"audit":[{"name":"rule","webhook":{"url":"https://rule-audit.example.com"}}]}},
			{"name":"proxy","match":[{"domains":["*.inspect.test"],"ports":[8443],"schemes":["http","https"]}],"actions":{"proxy":{"url":"https://proxy.example:443"}}}
		]
	}`), &source.Spec); err != nil {
		t.Fatal(err)
	}
	f.securityProfiles.UpdateObject(source)
	var wire securityv1.SecurityProfile
	testutil.Eventually(t, func() bool {
		resource, found := currentSnapshot(
			t,
			f.compiler,
		).Get(model.ResourceKey{TypeURL: model.SecurityProfileType, Name: source.ResourceName()})
		if !found {
			return false
		}
		if err := resource.Value.UnmarshalTo(&wire); err != nil {
			t.Fatal(err)
		}
		return true
	}, "profile carries EPE configuration")
	regs, err := wiring.BuildValidationFilters()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := securityprofile.FromXDS(&wire, "", regs)
	if err != nil {
		t.Fatal(err)
	}
	if len(profile.Rules) != 2 || profile.Rules[0].Name != "http" || len(profile.Audits) != 1 ||
		len(profile.Rules[0].Audits) != 1 ||
		profile.Meta.Name != source.Name ||
		profile.Meta.Namespace != source.Namespace ||
		profile.Meta.SourceIdentity.UID != source.UID {
		t.Fatalf("HTTP rules, audit or source identity lost: %+v", profile)
	}
	if proxy := profile.Rules[1].Actions.Proxy; profile.Rules[1].Name != "proxy" ||
		proxy == nil || proxy.URL != "https://proxy.example:443" {
		t.Fatalf("proxy lost in policy JSON: %+v", profile.Rules[1])
	}
	if !reflect.DeepEqual(profile.Spec.Inputs, source.Spec.Inputs) || profile.Inputs != nil {
		t.Fatal("HTTP policy lost inputs or resolved inputs on the control plane")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire.PolicyJson, &fields); err != nil {
		t.Fatal(err)
	}
	for key := range fields {
		if key != "rules" && key != "audit" && key != "inputs" {
			t.Fatalf("non-HTTP field %q was sent to EPE", key)
		}
	}
	if len(profile.Spec.Rules) != 2 || profile.Spec.Rules[0].Actions.TLS != nil || len(source.Spec.Rules) != 3 {
		t.Fatal("HTTP view retained TLS rules or mutated the source")
	}
}
