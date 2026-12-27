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

package xds

import (
	"context"
	"slices"
	"testing"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"istio.io/istio/pkg/util/sets"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/model"
)

type demandRecordingGenerator struct {
	inner ResourceGenerator
	last  GenerationRequest
}

func (g *demandRecordingGenerator) Generate(ctx context.Context, request GenerationRequest) (GeneratedDelta, error) {
	g.last = request
	return g.inner.Generate(ctx, request)
}

func TestDemandSubscriptionPreservesOtherResources(t *testing.T) {
	for _, typeURL := range []string{model.WorkloadType, model.TrafficPolicyType, model.SandboxType} {
		t.Run(typeURL, func(t *testing.T) {
			a := addressResource(t, "a", "old")
			b := addressResource(t, "b", "b")
			changed := addressResource(t, "a", "new")
			demandName := func(name string) string { return name }
			if typeURL == model.WorkloadType {
				a.Aliases = []string{"alias-a"}
				b.Aliases = []string{"alias-b"}
				changed.Aliases = []string{"alias-a"}
				demandName = func(name string) string { return "alias-" + name }
			}
			var dependencies []model.Resource
			switch typeURL {
			case model.TrafficPolicyType:
				dependencies = []model.Resource{workloadWithTrafficRefs(t, a, "a", "b")}
				a = sharedTrafficResource(t, "a", securityv1.TrafficPolicy_ALLOW)
				b = sharedTrafficResource(t, "b", securityv1.TrafficPolicy_ALLOW)
				changed = sharedTrafficResource(t, "a", securityv1.TrafficPolicy_DENY)
			case model.SandboxType:
				a = sandboxResource(t, "a")
				b = sandboxResource(t, "b")
				changed = sandboxResourceWithAttester(t, "a", "new-attester")
				a.Aliases = []string{"alias-a"}
				b.Aliases = []string{"alias-b"}
				changed.Aliases = []string{"alias-a"}
				demandName = func(name string) string { return "alias-" + name }
			}
			recorder := &demandRecordingGenerator{inner: testGenerators(nil)[typeURL]}
			server := newTestServerWithGenerators(t, gatewayScope(), append(dependencies, a, b),
				map[string]ResourceGenerator{typeURL: recorder})
			stream := newFakeStream(t.Context(), 1)
			subscription := server.resources.Subscribe(t.Context(), model.ClientScope{})
			watches := map[string]*watchState{}
			send := func(request *discoveryv3.DeltaDiscoveryRequest) *discoveryv3.DeltaDiscoveryResponse {
				t.Helper()
				before := len(stream.sent())
				if err := server.server.handleRequest(
					stream,
					server.scope,
					log,
					watches,
					subscription,
					request,
				); err != nil {
					t.Fatal(err)
				}
				responses := stream.sent()
				if len(responses) != before+1 {
					t.Fatalf("got %d new responses, want 1", len(responses)-before)
				}
				return responses[len(responses)-1]
			}
			response := send(nodeRequest(typeURL, demandName("a")))
			for _, name := range []string{"b", "b"} {
				response = send(&discoveryv3.DeltaDiscoveryRequest{
					TypeUrl:                typeURL,
					ResourceNamesSubscribe: []string{demandName(name)},
					ResponseNonce:          response.Nonce,
				})
				if !slices.Equal(resourceNames(response), []string{name}) || len(response.RemovedResources) != 0 {
					t.Fatalf("demand must only resend %s: %v", name, response)
				}
				if !slices.Equal(recorder.last.Subscription.Names(), []string{demandName(name)}) {
					t.Fatalf("demand regenerated unrelated subscriptions: %v", recorder.last.Subscription.Names())
				}
				if len(watches[typeURL].sent) != 2 || len(watches[typeURL].names) != 2 {
					t.Fatalf("demand lost previous stream state: %+v", watches[typeURL])
				}
			}
			// The earlier subscription must still receive changes and deletions.
			for _, next := range []*model.Resource{&changed, nil} {
				before := server.resources.Snapshot()
				change := model.ResourceChange{Key: a.Key, Old: &a, New: next}
				changes := []model.ResourceChange{change}
				if next == nil && typeURL == model.TrafficPolicyType {
					unbound := workloadWithTrafficRefs(t, addressResource(t, dependencies[0].Key.Name, "unbound"), "b")
					changes = append(
						changes,
						model.ResourceChange{Key: unbound.Key, Old: &dependencies[0], New: &unbound},
					)
				}
				after, _, err := before.Apply(changes)
				if err != nil {
					t.Fatal(err)
				}
				server.resources.publish(after)
				if err := server.server.pushUpdate(stream, server.scope, log, watches,
					updateBetween(before, after, changes)); err != nil {
					t.Fatal(err)
				}
				responses := stream.sent()
				response = responses[len(responses)-1]
				if next != nil {
					if !slices.Equal(resourceNames(response), []string{"a"}) {
						t.Fatalf("lost update: %v", response)
					}
					a = *next
				} else if !slices.Equal(response.RemovedResources, []string{"a"}) {
					t.Fatalf("lost deletion: %v", response)
				}
			}
			if typeURL == model.WorkloadType || typeURL == model.SandboxType {
				// Acknowledge the deletion, retire its alias and demand a missing name together.
				response = send(&discoveryv3.DeltaDiscoveryRequest{
					TypeUrl:                  typeURL,
					ResourceNamesSubscribe:   []string{"missing"},
					ResourceNamesUnsubscribe: []string{demandName("a")},
					ResponseNonce:            response.Nonce,
				})
				if !slices.Equal(recorder.last.Subscription.Names(), []string{"missing"}) ||
					!slices.Equal(response.RemovedResources, []string{"missing"}) {
					t.Errorf("after removal: selected=%v response=%v", recorder.last.Subscription.Names(), response)
				}
				response = send(&discoveryv3.DeltaDiscoveryRequest{
					TypeUrl:                  typeURL,
					ResourceNamesUnsubscribe: []string{"missing"},
					ResponseNonce:            response.Nonce,
				})
				view := recorder.last.Subscription
				if len(view.Names()) != 0 || len(view.sent) != 0 || watches[typeURL].sent["b"] == "" ||
					len(response.Resources) != 0 || len(response.RemovedResources) != 0 {
					t.Fatalf("after miss: selection=%+v retained=%v response=%v", view, watches[typeURL].sent, response)
				}
			}
			response = send(&discoveryv3.DeltaDiscoveryRequest{
				TypeUrl:                  typeURL,
				ResourceNamesUnsubscribe: []string{demandName("b")},
				ResponseNonce:            response.Nonce,
			})
			if len(response.RemovedResources) != 0 || len(watches[typeURL].sent) != 0 {
				t.Fatalf("unsubscribe must forget sent state without deleting the resource: %v", response)
			}
			// The client can reacquire b before receiving the unsubscribe response.
			// Even with an unchanged version, resubscription must return b.
			response = send(&discoveryv3.DeltaDiscoveryRequest{
				TypeUrl:                typeURL,
				ResourceNamesSubscribe: []string{demandName("b")},
			})
			if !slices.Equal(resourceNames(response), []string{"b"}) || len(response.RemovedResources) != 0 {
				t.Fatalf("resubscribe lost resource: %v", response)
			}
			// Initial versions must reconcile the whole restored subscription,
			// including a cached resource deleted while the client was offline.
			watches = map[string]*watchState{}
			reconnect := nodeRequest(typeURL, demandName("b"))
			reconnect.InitialResourceVersions = map[string]string{"a": "cached-before-deletion"}
			response = send(reconnect)
			if !slices.Equal(response.RemovedResources, []string{"a"}) {
				t.Fatalf("reconnect lost cached removal: %v", response)
			}
		})
	}
}

func TestDemandUnsubscribeBeforeQueuedRemoval(t *testing.T) {
	// The snapshot can advance before the stream processes the corresponding
	// removal. Retiring a missing alias must not lose its old wire identity.
	a := addressResource(t, "a", "old", "alias")
	b := selectionWorkload(t, "b", "demo", "node-a", "svc", "")
	c := selectionWorkload(t, "c", "demo", "node-a", "svc", "")
	service := selectionService(t, "demo/svc", "vip")
	server := newTestServer(t, gatewayScope(), []model.Resource{a, b, c, service}, nil)
	stream := newFakeStream(t.Context(), 1)
	sub := server.resources.Subscribe(t.Context(), server.scope)
	watches := map[string]*watchState{}
	initial := nodeRequest(model.WorkloadType, "alias", "vip", "c")
	if err := server.server.handleRequest(stream, server.scope, log, watches, sub, initial); err != nil {
		t.Fatal(err)
	}
	server.resources.publish(selectionSnapshot(t, []model.Resource{b, c}))
	retire := request(model.WorkloadType)
	retire.ResourceNamesUnsubscribe = []string{"alias", "vip"}
	if err := server.server.handleRequest(stream, server.scope, log, watches, sub, retire); err != nil {
		t.Fatal(err)
	}
	if err := server.server.pushUpdate(stream, server.scope, log, watches, <-sub.Updates()); err != nil {
		t.Fatal(err)
	}
	responses := stream.sent()
	if len(responses) != 3 || !slices.Equal(responses[2].RemovedResources, []string{"a", "b"}) ||
		len(watches[model.WorkloadType].sent) != 1 || watches[model.WorkloadType].sent["c"] == "" {
		t.Fatalf("lost queued deletion or retained member: %v", responses)
	}
}

func TestDemandSubscriptionKeepsExpandedSelection(t *testing.T) {
	workload := addressResource(t, "a", "a")
	workload.Aliases = []string{"alias"}
	snapshot := selectionSnapshot(t, []model.Resource{workload, selectionService(t, "service")})
	for _, names := range [][]string{nil, {"*"}, {"service"}} {
		if _, ok := demandSubscriptionView(snapshot, model.WorkloadType, names); ok {
			t.Fatalf("%v should use complete selection", names)
		}
	}
	if _, ok := demandSubscriptionView(snapshot, model.AddressType, []string{"a"}); ok {
		t.Fatal("Address selection must retain its scope and Service expansion semantics")
	}
}

func TestSandboxAliasUnsubscribeKeepsOtherInterest(t *testing.T) {
	resource := sandboxResource(t, "sandbox")
	resource.Aliases = []string{"alias"}
	snapshot := selectionSnapshot(t, []model.Resource{resource})
	for _, retained := range []string{resource.XDSName, "alias"} {
		watch := &watchState{names: sets.New(retained), sent: map[string]string{resource.XDSName: "accepted"}}
		unsubscribed := "alias"
		if retained == "alias" {
			unsubscribed = resource.XDSName
		}
		view, ok := demandReconciliationView(
			snapshot,
			model.SandboxType,
			gatewayScope(),
			watch,
			nil,
			[]string{unsubscribed},
		)
		if !ok || !slices.Equal(view.Names(), []string{resource.XDSName}) ||
			watch.sent[resource.XDSName] != "accepted" {
			t.Fatalf("unsubscribing %s lost retained %s: %+v, %+v", unsubscribed, retained, view, watch.sent)
		}
	}
}

func TestDemandTrafficPolicyStillRequiresWorkloadReference(t *testing.T) {
	a := sharedTrafficResource(t, "a", securityv1.TrafficPolicy_ALLOW)
	orphan := sharedTrafficResource(t, "orphan", securityv1.TrafficPolicy_ALLOW)
	workload := workloadWithTrafficRefs(t, addressResource(t, "w", "w"), "a")
	server := newTestServer(t, gatewayScope(), []model.Resource{a, orphan, workload}, nil)
	stream := newFakeStream(t.Context(), 1)
	subscription := server.resources.Subscribe(t.Context(), model.ClientScope{})
	watches := map[string]*watchState{}
	for _, name := range []string{"a", "orphan"} {
		if err := server.server.handleRequest(stream, server.scope, log, watches, subscription,
			nodeRequest(model.TrafficPolicyType, name)); err != nil {
			t.Fatal(err)
		}
	}
	response := stream.sent()[1]
	if len(response.Resources) != 0 || !slices.Equal(response.RemovedResources, []string{"orphan"}) {
		t.Fatalf("named demand widened policy visibility: %v", response)
	}
	if _, ok := watches[model.TrafficPolicyType].sent["a"]; !ok {
		t.Fatal("denied demand removed earlier policy")
	}
}

func TestMissingTrafficPolicyDemandFlushesWorkloadBinding(t *testing.T) {
	for _, deleteBody := range []bool{false, true} {
		policy := sharedTrafficResource(t, "p", securityv1.TrafficPolicy_ALLOW)
		w := workloadWithTrafficRefs(t, addressResource(t, "w", "w"), "p")
		server := newTestServer(t, gatewayScope(), []model.Resource{policy, w}, nil)
		stream := newFakeStream(t.Context(), 1)
		subscription := server.resources.Subscribe(t.Context(), model.ClientScope{})
		watches := map[string]*watchState{}
		if err := server.server.handleRequest(stream, server.scope, log, watches, subscription,
			nodeRequest(model.WorkloadType, "w")); err != nil {
			t.Fatal(err)
		}
		unbound := workloadWithTrafficRefs(t, addressResource(t, "w", "unbound"))
		resources := []model.Resource{unbound}
		if !deleteBody {
			resources = append(resources, policy)
		}
		next, err := model.NewResourceSet(resources)
		if err != nil {
			t.Fatal(err)
		}
		server.resources.publish(next) // Deliberately leave the Workload push queued.
		if err := server.server.handleRequest(stream, server.scope, log, watches, subscription,
			nodeRequest(model.TrafficPolicyType, "p")); err != nil {
			t.Fatal(err)
		}
		sent := stream.sent()
		if len(sent) != 3 || sent[1].TypeUrl != model.WorkloadType || sent[2].TypeUrl != model.TrafficPolicyType ||
			!slices.Equal(
				resourceNames(sent[1]),
				[]string{"w"},
			) || !slices.Equal(sent[2].RemovedResources, []string{"p"}) {
			t.Fatalf("binding must precede missing policy (delete=%v): %v", deleteBody, sent)
		}
		if sent[1].SystemVersionInfo != sent[2].SystemVersionInfo {
			t.Fatal("responses used different publications")
		}
	}
}

func TestTrafficPolicyEvictionReconcilesOnlyNewDemands(t *testing.T) {
	a := sharedTrafficResource(t, "a", securityv1.TrafficPolicy_ALLOW)
	b := sharedTrafficResource(t, "b", securityv1.TrafficPolicy_ALLOW)
	c := sharedTrafficResource(t, "c", securityv1.TrafficPolicy_ALLOW)
	orphan := sharedTrafficResource(t, "orphan", securityv1.TrafficPolicy_ALLOW)
	workload := workloadWithTrafficRefs(t, addressResource(t, "w", "w"), "a", "b", "c")
	recorder := &demandRecordingGenerator{inner: TrafficPolicyGenerator{}}
	scope := gatewayScope()
	server := newTestServerWithGenerators(t, scope, []model.Resource{a, b, c, orphan, workload},
		map[string]ResourceGenerator{model.TrafficPolicyType: recorder})
	stream := newFakeStream(t.Context(), 1)
	subscription := server.resources.Subscribe(t.Context(), model.ClientScope{})
	watches := map[string]*watchState{}
	send := func(subscribed, unsubscribed []string) *discoveryv3.DeltaDiscoveryResponse {
		t.Helper()
		req := nodeRequest(model.TrafficPolicyType, subscribed...)
		req.ResourceNamesUnsubscribe = unsubscribed
		if err := server.server.handleRequest(stream, scope, log, watches, subscription, req); err != nil {
			t.Fatal(err)
		}
		responses := stream.sent()
		return responses[len(responses)-1]
	}
	send([]string{"a", "b"}, nil)
	response := send([]string{"c", "missing", "orphan"}, []string{"a"})
	if !slices.Equal(recorder.last.Subscription.Names(), []string{"c", "missing", "orphan"}) {
		t.Fatalf("eviction reselected retained policies: %v", recorder.last.Subscription.Names())
	}
	if !slices.Equal(resourceNames(response), []string{"c"}) ||
		!slices.Equal(response.RemovedResources, []string{"missing", "orphan"}) {
		t.Fatalf("eviction lost new demand or widened scope: %v", response)
	}
	watch := watches[model.TrafficPolicyType]
	if _, retained := watch.sent["a"]; retained || watch.sent["b"] != b.Hash || watch.sent["c"] != c.Hash {
		t.Fatalf("eviction corrupted sent versions: %v", watch.sent)
	}
	response = send(nil, []string{"c"})
	if len(recorder.last.Subscription.Names()) != 0 || len(response.Resources) != 0 ||
		len(response.RemovedResources) != 0 || watch.sent["b"] != b.Hash {
		t.Fatalf("unsubscribe-only request must preserve unrelated policies without regeneration: %v", response)
	}
	response = send([]string{"c"}, nil)
	if !slices.Equal(resourceNames(response), []string{"c"}) {
		t.Fatalf("unchanged policy was not returned after eviction: %v", response)
	}
	// A retained subscription must still receive subsequent policy updates.
	changed := sharedTrafficResource(t, "b", securityv1.TrafficPolicy_DENY)
	before := server.resources.Snapshot()
	change := model.ResourceChange{Key: b.Key, Old: &b, New: &changed}
	after, _, err := before.Apply([]model.ResourceChange{change})
	if err != nil {
		t.Fatal(err)
	}
	server.resources.publish(after)
	if err := server.server.pushUpdate(stream, scope, log, watches,
		updateBetween(before, after, []model.ResourceChange{change})); err != nil {
		t.Fatal(err)
	}
	responses := stream.sent()
	response = responses[len(responses)-1]
	if !slices.Equal(resourceNames(response), []string{"b"}) || watch.sent["b"] != changed.Hash {
		t.Fatalf("retained policy stopped receiving updates: %v", response)
	}
}

func TestTrafficPolicyEvictionPreservesExpandedReconciliation(t *testing.T) {
	a := sharedTrafficResource(t, "a", securityv1.TrafficPolicy_ALLOW)
	a.Aliases = []string{"alias-a"}
	b := sharedTrafficResource(t, "b", securityv1.TrafficPolicy_ALLOW)
	snapshot := selectionSnapshot(t, []model.Resource{a, b})
	for _, unsubscribed := range []string{"a", "alias-a", "*", "missing", "b"} {
		// b also appears in subscribed: unsubscribe precedence stays on the full path.
		if _, ok := demandReconciliationView(snapshot, model.TrafficPolicyType,
			gatewayScope(), &watchState{}, []string{"b"}, []string{unsubscribed}); ok {
			t.Fatalf("unsubscribe %q must retain full reconciliation semantics", unsubscribed)
		}
	}
}

func TestQueuedSandboxDeletionBeforeNewDemand(t *testing.T) {
	const alias, name = "demo/s", "kruise:s"
	old := sandboxResourceWithAttester(t, name, "old")
	old.Aliases = []string{alias}
	keep := sandboxResource(t, "keep")
	source := sourceReaderFunc(func(key model.ResourceKey) (model.SourceIdentity, bool) {
		return model.SourceIdentity{}, key.Name == name || key.Name == "keep"
	})
	server := newTestServer(t, gatewayScope(), []model.Resource{old, keep}, nil)
	server.server.generators[model.SandboxType] = SandboxGenerator{Source: source}
	stream := newFakeStream(t.Context(), 1)
	sub := server.resources.Subscribe(t.Context(), server.scope)
	watches := map[string]*watchState{}
	send := func(req *discoveryv3.DeltaDiscoveryRequest) {
		t.Helper()
		if err := server.server.handleRequest(stream, server.scope, log, watches, sub, req); err != nil {
			t.Fatal(err)
		}
	}
	send(nodeRequest(model.SandboxType, alias, "keep"))
	w := watches[model.SandboxType]
	if w.sent[name] == "" || w.sent["keep"] == "" {
		t.Fatal("initial demand missing", w.sent)
	}
	server.resources.publish(selectionSnapshot(t, []model.Resource{keep}))
	deleted := <-sub.Updates()

	// The source is still observed but its replacement has not been published yet.
	retire := request(model.SandboxType)
	retire.ResourceNamesUnsubscribe = []string{alias}
	send(retire)
	if len(w.sandboxAliases) != 0 {
		t.Fatalf("retired alias retained: %v", w.sandboxAliases)
	}
	responses := stream.sent()
	if len(responses) != 2 || w.sent[name] != "" || !slices.Equal(responses[1].RemovedResources, []string{name}) {
		t.Fatalf("old Sandbox still outstanding after retirement: %v", stream.sent())
	}

	send(request(model.SandboxType, name))
	pos := len(stream.sent())
	if err := server.server.pushUpdate(stream, server.scope, log, watches, deleted); err != nil {
		t.Fatal(err)
	}
	if !w.pending.Contains(name) || len(stream.sent()) != pos || w.sent["keep"] == "" {
		t.Fatalf("old deletion cancelled new demand: pending=%v responses=%v", w.pending, stream.sent()[pos:])
	}
	next := sandboxResourceWithAttester(t, name, "new")
	server.resources.publish(selectionSnapshot(t, []model.Resource{keep, next}))
	if err := server.server.pushUpdate(stream, server.scope, log, watches, <-sub.Updates()); err != nil {
		t.Fatal(err)
	}
	if w.pending.Contains(name) || w.sent[name] != next.Hash {
		t.Fatalf("replacement missing: %v", w.sent)
	}
}

func TestSandboxBatchEvictionWithQueuedWithdrawal(t *testing.T) {
	old := sandboxResource(t, "kruise:a")
	old.Aliases = []string{"demo/s"}
	live := sandboxResource(t, "kruise:b")
	live.Aliases = []string{"demo/live"}
	replacement := sandboxResource(t, "kruise:c")
	replacement.Aliases = old.Aliases
	moved := sandboxResourceWithAttester(t, live.XDSName, "other")
	moved.Aliases = old.Aliases
	next := sandboxResource(t, "kruise:d")
	next.Aliases = live.Aliases

	for _, tc := range []struct {
		name    string
		current []model.Resource
		retire  []string
		removed []string
		kept    []string
	}{
		// Evicting a still-published alias must not fail a new demand for its UID.
		{"rebound", []model.Resource{replacement, live}, []string{"demo/s", "demo/live"}, []string{old.XDSName}, nil},
		{"deleted", []model.Resource{live}, []string{"demo/s", "demo/live"}, []string{old.XDSName}, nil},
		// The new owner of demo/s was previously delivered for demo/live.
		// Retiring demo/s must not suppress the withdrawal of that old binding.
		{
			"transferred", []model.Resource{moved, next}, []string{"demo/s"},
			[]string{old.XDSName, live.XDSName}, []string{next.XDSName},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newTestServer(t, gatewayScope(), []model.Resource{old, live}, nil)
			stream := newFakeStream(t.Context(), 1)
			sub := server.resources.Subscribe(t.Context(), server.scope)
			watches := map[string]*watchState{}
			initial := nodeRequest(model.SandboxType, "demo/s", "demo/live")
			if err := server.server.handleRequest(stream, server.scope, log, watches, sub, initial); err != nil {
				t.Fatal(err)
			}
			w := watches[model.SandboxType]
			if w.sent[old.XDSName] == "" || w.sent[live.XDSName] == "" {
				t.Fatal("missing initial Sandbox", w.sent)
			}
			// Advance the snapshot without consuming the queued deletion.
			server.resources.publish(selectionSnapshot(t, tc.current))
			retire := request(model.SandboxType)
			retire.ResourceNamesUnsubscribe = tc.retire
			if err := server.server.handleRequest(stream, server.scope, log, watches, sub, retire); err != nil {
				t.Fatal(err)
			}
			responses := stream.sent()
			if len(responses) != 2 || !slices.Equal(responses[1].RemovedResources, tc.removed) ||
				!slices.Equal(resourceNames(responses[1]), tc.kept) {
				t.Fatalf("unexpected Sandbox responses: %v", responses)
			}
			if !slices.Equal(newSubscriptionView(w).SentNames(), tc.kept) {
				t.Fatalf("unexpected retained Sandbox versions: %v", w.sent)
			}
		})
	}
}

func TestLateSandboxAliasEvictionPreservesMovedUID(t *testing.T) {
	// A UID moved from x to y. Before the unsubscribe for x arrives, it
	// moves again, possibly back to x. The withdrawal for y is still queued.
	for _, alias := range []string{"demo/z", "demo/x"} {
		latest := sandboxResource(t, "kruise:a")
		latest.Aliases = []string{alias}
		watch := &watchState{
			names: sets.New("demo/y"),
			sent:  map[string]string{latest.XDSName: "v2"},
			sandboxAliases: map[string]sandboxDelivery{
				"demo/x": {latest.XDSName, "v1"},
				"demo/y": {latest.XDSName, "v2"},
			},
		}
		demandReconciliationView(selectionSnapshot(t, []model.Resource{latest}), model.SandboxType,
			gatewayScope(), watch, nil, []string{"demo/x"})
		if watch.sent[latest.XDSName] != "v2" {
			t.Fatalf("late unsubscribe suppressed the withdrawal for demo/y after moving to %s", alias)
		}
	}
}
