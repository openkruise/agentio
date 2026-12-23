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

package validation

import (
	"testing"
	"testing/synctest"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
)

func TestSecurityProfileServiceExistence(t *testing.T) {
	stop := krt.WithStop(t.Context().Done())
	services := krt.NewMutableCollection[*corev1.Service](nil, nil, stop)
	checker := ReferenceChecker{
		sources:        ReferenceSources{Services: services.AsCollection(), RootNamespace: "root"},
		servicesSynced: krt.NewStatic(new(true), true, stop).AsCollection(),
	}
	src := model.SecurityProfile{Global: true}
	src.Spec.TCPRules = []agents.TCPRule{{Match: []agents.TCPMatch{{Peers: []agents.TrafficPolicyPeer{
		{Service: &agents.TrafficPolicyServiceRef{Name: "*"}},
		{Service: &agents.TrafficPolicyServiceRef{Name: "db"}},
	}}}}}
	issues := checker.SecurityProfile(nil, src)
	if len(issues) != 1 || issues[0].Field != "spec.tcpRules[0].match[0].peers[1].service.name" ||
		issues[0].Reason != "ServiceNotFound" {
		t.Fatalf("missing Service warning: %v", issues)
	}
	services.UpdateObject(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "root", Name: "db"}})
	if issues := checker.SecurityProfile(nil, src); len(issues) > 0 {
		t.Fatalf("global service reference: %v", issues)
	}
}

func TestTrafficPolicyServiceExistence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop := t.Context().Done()
		services := krt.NewMutableCollection[*corev1.Service](nil, nil, krt.WithStop(stop))
		ready := krt.NewStatic(new(false), true, krt.WithStop(stop))
		checker := ReferenceChecker{
			sources:        ReferenceSources{Services: services.AsCollection(), RootNamespace: "root"},
			servicesSynced: ready.AsCollection(),
		}
		src := model.TrafficPolicy{
			Name:   "global",
			Global: true,
			Spec: agents.TrafficPolicySpec{
				Egress: &agents.TrafficPolicyDirection{
					Rules: []agents.TrafficPolicyRule{{To: []agents.TrafficPolicyPeer{
						{Service: &agents.TrafficPolicyServiceRef{Name: "api"}},
						{Service: &agents.TrafficPolicyServiceRef{Namespace: "root", Name: "api"}},
						{Service: &agents.TrafficPolicyServiceRef{Name: "*"}},
					}}},
				},
			},
		}
		sources := krt.NewStaticCollection(nil, []model.TrafficPolicy{src}, krt.WithStop(stop))
		var calls int
		var issues []ReferenceIssue
		results := krt.NewCollection(sources, func(ctx krt.HandlerContext, p model.TrafficPolicy) *string {
			calls++
			issues = checker.TrafficPolicy(ctx, p)
			return &p.Name
		}, krt.WithStop(stop))
		if !results.WaitUntilSynced(stop) {
			t.Fatal("reference checker did not sync")
		}
		check := func(wantCalls, wantMissing int) {
			t.Helper()
			synctest.Wait()
			if calls != wantCalls {
				t.Fatalf("got %d evaluations, want %d", calls, wantCalls)
			}
			for _, got := range [][]ReferenceIssue{issues, checker.TrafficPolicy(nil, src)} {
				if len(got) != wantMissing {
					t.Fatalf("got %v, want %d missing references", got, wantMissing)
				}
				if wantMissing == 2 && (got[0].Field != "spec.egress.rules[0].to[0].service.name" ||
					got[1].Field != "spec.egress.rules[0].to[1].service.name") {
					t.Fatalf("wrong paths: %v", got)
				}
			}
		}
		check(1, 0)
		ready.Set(new(true))
		check(2, 2)
		service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "root", Name: "api"}}
		services.UpdateObject(service)
		check(3, 0)
		service = service.DeepCopy()
		service.Annotations = map[string]string{"change": "yes"}
		services.UpdateObject(service)
		check(3, 0)
		services.DeleteObject("root/api")
		check(4, 2)
	})
}
