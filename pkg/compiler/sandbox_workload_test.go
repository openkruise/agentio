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
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	workloadv1 "github.com/openkruise/agentio/api/workload/v1"
	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/model"
)

func compatibilityWorkload(
	t *testing.T,
	snapshot model.ResourceSet,
	uid string,
) (*workloadv1.Workload, model.Resource) {
	t.Helper()
	r, ok := snapshot.Get(model.ResourceKey{TypeURL: model.AddressType, Name: uid})
	if !ok {
		return nil, model.Resource{}
	}
	a := &workloadv1.Address{}
	if err := resourceValue(t, r).UnmarshalTo(a); err != nil {
		t.Fatal(err)
	}
	return a.GetWorkload(), r
}

func compatibilityExtension(t *testing.T, workload *workloadv1.Workload, name string, out proto.Message) bool {
	t.Helper()
	for _, ext := range workload.GetExtensions() {
		if ext.Name == name {
			if err := ext.Config.UnmarshalTo(out); err != nil {
				t.Fatal(err)
			}
			return true
		}
	}
	return false
}

func compatibilityTraffic(
	action agentsv1alpha1.RuleAction,
	peer agentsv1alpha1.TrafficPolicyPeer,
) agentsv1alpha1.TrafficPolicySpec {
	return agentsv1alpha1.TrafficPolicySpec{Egress: &agentsv1alpha1.TrafficPolicyDirection{
		Rules: []agentsv1alpha1.TrafficPolicyRule{{Action: action, To: []agentsv1alpha1.TrafficPolicyPeer{peer}}},
	}}
}

func compatibilitySecurity(domain string) agentsv1alpha1.SecurityProfileSpec {
	return agentsv1alpha1.SecurityProfileSpec{Rules: []agentsv1alpha1.SecurityRule{{
		Name:  "https",
		Match: []agentsv1alpha1.RuleMatch{{Domains: []string{domain}}},
	}}}
}

func TestSandboxLifecycleKeepsSharedWorkloadPolicies(t *testing.T) {
	f := newIncrementalFixture(t)
	a, b := testWorkload("demo", "a", "10.0.0.1"), testWorkload("demo", "b", "10.0.0.2")
	f.workloads.UpdateObject(a)
	f.workloads.UpdateObject(b)
	s := model.Sandbox{UID: "actor", Namespace: "demo", Attester: &model.Attester{WorkloadUID: a.UID}}
	f.sandboxes.UpdateObject(s)
	f.setResolved("api.example", netip.MustParseAddr("192.0.2.1"))
	shared := model.TrafficPolicy{
		Name:      "shared",
		Namespace: "demo",
		Spec: compatibilityTraffic(
			agentsv1alpha1.RuleActionAllow,
			agentsv1alpha1.TrafficPolicyPeer{FQDN: "api.example"},
		),
	}
	shared.Spec.Selector = metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "missing", Operator: metav1.LabelSelectorOpDoesNotExist},
		},
	}
	f.trafficPolicies.UpdateObject(shared)
	security := compatibilitySecurity("first.example")
	s.Policies = &model.SandboxPolicies{SecurityProfile: &agentsv1alpha1.SecurityProfileSpec{Rules: security.Rules}}
	f.sandboxes.UpdateObject(s)
	await := func(uid, host string) model.ResourceSet {
		t.Helper()
		var snap model.ResourceSet
		testutil.Eventually(t, func() bool {
			snap = currentSnapshot(t, f.compiler)
			w, _ := compatibilityWorkload(t, snap, uid)
			manifest := manifestAt(t, f.compiler, s.UID)
			rules := inlineProfileAt(t, manifest).GetSniPolicy().GetRules()
			return len(w.GetAuthorizationPolicies()) == 1 && manifest.GetAttester().GetWorkloadUid() == uid &&
				len(
					manifest.GetExtensions(),
				) == 1 && len(rules) == 1 && slices.Equal(rules[0].GetMatch().GetSni(), []string{host})
		}, "Sandbox retains its inline SNI independently of the host's shared policies")
		return snap
	}
	initial := await(a.UID, "first.example")
	m, _ := initial.Get(model.ResourceKey{TypeURL: model.SandboxType, Name: s.UID})
	wa, waResource := compatibilityWorkload(t, initial, a.UID)
	authKey := model.ResourceKey{TypeURL: model.WorkloadAuthorizationType, Name: wa.AuthorizationPolicies[0]}
	auth, _ := initial.Get(authKey)
	settle()
	calls := f.resolutionCount("api.example")
	shared.Spec = *shared.Spec.DeepCopy()
	shared.Spec.Egress.Rules[0].Action = agentsv1alpha1.RuleActionReject
	f.trafficPolicies.UpdateObject(shared)
	testutil.Eventually(t, func() bool {
		r, ok := currentSnapshot(t, f.compiler).Get(authKey)
		return ok && r.Hash != auth.Hash
	}, "shared body updates compatibility")
	current := currentSnapshot(t, f.compiler)
	newManifest, _ := current.Get(m.Key)
	_, newWorkload := compatibilityWorkload(t, current, a.UID)
	if newManifest.Hash != m.Hash || newWorkload.Hash != waResource.Hash {
		t.Fatal("body-only update republished Sandbox or Workload references")
	}
	if got := f.resolutionCount("api.example") - calls; got != 1 {
		t.Fatalf("policy was re-resolved during projection: %d calls", got)
	}
	security = compatibilitySecurity("*bad.example")
	s.Policies = &model.SandboxPolicies{SecurityProfile: &agentsv1alpha1.SecurityProfileSpec{Rules: security.Rules}}
	f.sandboxes.UpdateObject(s)
	testutil.Eventually(t, func() bool {
		return f.compiler.Failures()["SandboxPolicies/"+s.UID] != ""
	}, "invalid SNI retains the last valid policy")
	await(a.UID, "first.example")
	if _, ok := currentSnapshot(t, f.compiler).Get(authKey); !ok {
		t.Fatal("SNI failure removed TrafficPolicy compatibility")
	}
	security = compatibilitySecurity("restored.example")
	s.Policies = &model.SandboxPolicies{SecurityProfile: &agentsv1alpha1.SecurityProfileSpec{Rules: security.Rules}}
	f.sandboxes.UpdateObject(s)
	await(a.UID, "restored.example")
	s.Attester = &model.Attester{WorkloadUID: b.UID}
	f.sandboxes.UpdateObject(s)
	await(b.UID, "restored.example")
	testutil.Eventually(t, func() bool {
		snap := currentSnapshot(t, f.compiler)
		w, _ := compatibilityWorkload(t, snap, a.UID)
		_, authExists := snap.Get(authKey)
		return len(w.GetAuthorizationPolicies()) == 1 && authExists
	}, "move preserves shared policies on the previous Workload")
	s.Attester = nil
	f.sandboxes.UpdateObject(s)
	testutil.Eventually(t, func() bool {
		w, _ := compatibilityWorkload(t, currentSnapshot(t, f.compiler), b.UID)
		manifest := manifestAt(t, f.compiler, s.UID)
		return len(w.GetAuthorizationPolicies()) == 1 && manifest != nil && manifest.GetAttester() == nil
	}, "unbind preserves shared Workload references")
	s.Attester = &model.Attester{WorkloadUID: b.UID}
	f.sandboxes.UpdateObject(s)
	await(b.UID, "restored.example")
	f.sandboxes.DeleteObject(s.UID)
	testutil.Eventually(t, func() bool {
		snap := currentSnapshot(t, f.compiler)
		w, _ := compatibilityWorkload(t, snap, b.UID)
		for _, r := range snap.List(model.WorkloadAuthorizationType) {
			if strings.Contains(r.Key.Name, "/sandbox-") {
				return false
			}
		}
		return len(w.GetAuthorizationPolicies()) == 1 && len(snap.List(model.SandboxType)) == 0
	}, "deleting a Sandbox preserves shared Workload policies")
}

func TestMultipleSandboxesShareWorkloadWithoutProjection(t *testing.T) {
	f := newIncrementalFixture(t)
	host := testWorkload("demo", "pool", "10.0.0.1")
	f.workloads.UpdateObject(host)
	for _, uid := range []string{"a", "b"} {
		f.sandboxes.UpdateObject(model.Sandbox{
			UID:       uid,
			Namespace: "demo",
			Attester:  &model.Attester{WorkloadUID: host.UID},
			Policies: &model.SandboxPolicies{
				SecurityProfile: &agentsv1alpha1.SecurityProfileSpec{
					Rules: compatibilitySecurity(uid + ".example").Rules,
				},
			},
		})
	}
	var hostHash string
	testutil.Eventually(t, func() bool {
		snapshot := currentSnapshot(t, f.compiler)
		w, resource := compatibilityWorkload(t, snapshot, host.UID)
		hostHash = resource.Hash
		if w == nil || len(snapshot.List(model.SandboxType)) != 2 || len(w.GetAuthorizationPolicies()) != 0 {
			return false
		}
		return len(snapshot.List(model.WorkloadAuthorizationType)) == 0 && len(f.compiler.Failures()) == 0 &&
			len(manifestAt(t, f.compiler, "a").GetExtensions()) == 1 &&
			len(manifestAt(t, f.compiler, "b").GetExtensions()) == 1
	}, "multiple Sandboxes do not require Workload projection")
	f.sandboxes.DeleteObject("b")
	testutil.Eventually(t, func() bool {
		snapshot := currentSnapshot(t, f.compiler)
		_, resource := compatibilityWorkload(t, snapshot, host.UID)
		rules := inlineProfileAt(t, manifestAt(t, f.compiler, "a")).GetSniPolicy().GetRules()
		return len(snapshot.List(model.SandboxType)) == 1 && resource.Hash == hostHash &&
			len(rules) == 1 && slices.Equal(rules[0].GetMatch().GetSni(), []string{"a.example"})
	}, "removing a Sandbox leaves the host and the other Sandbox policy unchanged")
}

// Shared policy rules must not be copied into one Authorization per Workload.
func TestLegacyTrafficPolicySharedAcrossWorkloads(t *testing.T) {
	f := newIncrementalFixture(t, func(i *Inputs) { i.SandboxMode = false })
	const count = 16
	var workloads []model.Workload
	for i := range count {
		w := testWorkload("demo", fmt.Sprintf("client-%d", i), fmt.Sprintf("10.0.0.%d", i+1))
		w.Labels = map[string]string{"app": "client"}
		workloads = append(workloads, w)
		f.workloads.UpdateObject(w)
		f.sandboxes.UpdateObject(testSandboxForWorkload(w))
	}
	spec := compatibilityTraffic(agentsv1alpha1.RuleActionAllow, agentsv1alpha1.TrafficPolicyPeer{CIDR: "192.0.2.0/24"})
	f.trafficPolicies.UpdateObject(model.TrafficPolicy{Name: "global", Global: true, Spec: spec})
	f.trafficPolicies.UpdateObject(model.TrafficPolicy{Name: "namespace", Namespace: "demo", Spec: spec})
	selected := model.TrafficPolicy{Name: "selected", Namespace: "demo", Spec: *spec.DeepCopy()}
	selected.Spec.Selector = metav1.LabelSelector{MatchLabels: map[string]string{"app": "client"}}
	f.trafficPolicies.UpdateObject(selected)
	var before model.ResourceSet
	testutil.Eventually(t, func() bool {
		before = currentSnapshot(t, f.compiler)
		if len(before.List(model.WorkloadAuthorizationType)) != 3 {
			return false
		}
		for _, w := range workloads {
			wire, _ := compatibilityWorkload(t, before, w.UID)
			if !slices.Equal(wire.GetAuthorizationPolicies(), []string{"demo/selected-egress"}) {
				return false
			}
		}
		return true
	}, "all Workloads reference the same shared policy")
	key := model.ResourceKey{TypeURL: model.WorkloadAuthorizationType, Name: "demo/selected-egress"}
	old, _ := before.Get(key)
	selected.Spec = *selected.Spec.DeepCopy()
	selected.Spec.Egress.Rules[0].Action = agentsv1alpha1.RuleActionReject
	f.trafficPolicies.UpdateObject(selected)
	testutil.Eventually(t, func() bool {
		r, found := currentSnapshot(t, f.compiler).Get(key)
		return found && r.Hash != old.Hash
	}, "body update replaces the one shared Authorization")
	settle()
	after := currentSnapshot(t, f.compiler)
	for _, w := range workloads {
		_, a := compatibilityWorkload(t, before, w.UID)
		_, b := compatibilityWorkload(t, after, w.UID)
		if a.Hash != b.Hash {
			t.Fatal("shared body update changed Workload references")
		}
	}
	f.trafficPolicies.DeleteObject(selected.ResourceName())
	testutil.Eventually(t, func() bool {
		snapshot := currentSnapshot(t, f.compiler)
		if len(snapshot.List(model.WorkloadAuthorizationType)) != 2 {
			return false
		}
		for _, w := range workloads {
			wire, _ := compatibilityWorkload(t, snapshot, w.UID)
			if len(wire.GetAuthorizationPolicies()) != 0 {
				return false
			}
		}
		return true
	}, "deletion withdraws selector policy while retaining baselines")
}
