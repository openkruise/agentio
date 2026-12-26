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

package store

import (
	"context"
	"fmt"
	"testing"

	"google.golang.org/protobuf/types/known/anypb"
	"istio.io/istio/pkg/util/sets"

	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/model"
)

func sandboxNoticeResource(t testing.TB, uid, owner, value string) model.Resource {
	t.Helper()
	r, err := model.NewResource(model.ResourceKey{TypeURL: model.SandboxType, Name: uid}, "",
		model.Prebuilt(&anypb.Any{TypeUrl: model.SandboxType, Value: []byte(value)}), nil,
		model.ResourceFacts{Sandbox: &model.SandboxResourceFacts{AttesterWorkloadUID: owner}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSandboxNotificationsFollowOwnership(t *testing.T) {
	store := New(newSnapshot(t))
	scopes := map[string]model.ClientScope{
		"a":         {Class: model.ClientDedicatedZTunnel, WorkloadUID: "a"},
		"b":         {Class: model.ClientDedicatedZTunnel, WorkloadUID: "b"},
		"unrelated": {Class: model.ClientDedicatedZTunnel, WorkloadUID: "unrelated"},
		"gateway":   {Class: model.ClientAgentioEgress, WorkloadUID: "gateway"},
		"shared":    {Class: model.ClientSharedZTunnel, NodeName: "node"},
	}
	subs := map[string]Subscription{}
	for name, scope := range scopes {
		sub := store.Subscribe(t.Context(), scope)
		sub.Watch(model.SandboxType)
		sub.Watch(model.SandboxType) // Repeated watches must not duplicate notifications.
		subs[name] = sub
	}
	other := store.Subscribe(t.Context(), scopes["a"])
	other.Watch(model.SecretType)
	check := func(want ...string) {
		t.Helper()
		expected := sets.New(want...)
		for name, sub := range subs {
			select {
			case <-sub.Updates():
				if !expected.Contains(name) {
					t.Errorf("unexpected notification: %s", name)
				}
			default:
				if expected.Contains(name) {
					t.Errorf("missing notification: %s", name)
				}
			}
		}
		select {
		case <-other.Updates():
			t.Fatal("Sandbox notice reached an unrelated type")
		default:
		}
	}
	a := sandboxNoticeResource(t, "sandbox", "a", "v1")
	b := sandboxNoticeResource(t, "sandbox", "b", "v2")
	var previous *model.Resource
	for _, tc := range []struct {
		name string
		next *model.Resource
		want []string
	}{
		{"create", &a, []string{"a", "gateway", "shared"}},
		{"move", &b, []string{"a", "b", "gateway", "shared"}},
		{"delete", nil, []string{"b", "gateway", "shared"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.Apply([]model.ResourceChange{{Key: a.Key, Old: previous, New: tc.next}}); err != nil {
				t.Fatal(err)
			}
			check(tc.want...)
			previous = tc.next
		})
	}
	store.NotifyKeys([]model.ResourceKey{a.Key})
	check("gateway", "shared")
	store.NotifyType(model.SandboxType)
	check("a", "b", "unrelated", "gateway", "shared")
}

func TestSandboxNotificationBatchAndCancellation(t *testing.T) {
	store := New(newSnapshot(t))
	ctx, cancel := context.WithCancel(t.Context())
	sub := store.Subscribe(ctx, model.ClientScope{Class: model.ClientDedicatedZTunnel, WorkloadUID: "a"})
	sub.Watch(model.SandboxType)
	sub.Watch(model.AddressType)
	a := sandboxNoticeResource(t, "sandbox", "a", "one")
	b := sandboxNoticeResource(t, "sandbox", "b", "two")
	// The mailbox must retain the old owner's withdrawal across a move and delete.
	var previous *model.Resource
	for _, next := range []*model.Resource{&a, &b, nil} {
		if _, err := store.Apply([]model.ResourceChange{{Key: a.Key, Old: previous, New: next}}); err != nil {
			t.Fatal(err)
		}
		previous = next
	}
	update := <-sub.Updates()
	candidates := update.Candidates(model.SandboxType)
	if len(candidates) != 1 || len(candidates[0].Identities) != 2 {
		t.Fatalf("lost ownership history: %+v", candidates)
	}
	// Combining watched types must not mutate the reusable type or owner indexes.
	address := newSnapshot(t, "address").List(model.AddressType)[0]
	if _, err := store.Apply(
		[]model.ResourceChange{{Key: a.Key, New: &a}, {Key: address.Key, New: &address}},
	); err != nil {
		t.Fatal(err)
	}
	<-sub.Updates()
	cancel()
	testutil.Eventually(t, func() bool {
		store.mu.RLock()
		defer store.mu.RUnlock()
		return len(store.subscribers) == 0 && len(store.subscribersByType) == 0 &&
			len(store.sandboxSubscribersByWorkload) == 0
	}, "scope indexes released")
}

func BenchmarkSandboxNotificationFanout(b *testing.B) {
	for _, clients := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprintf("clients=%d", clients), func(b *testing.B) {
			ctx := b.Context()
			store := New(newSnapshot(b))
			var owner Subscription
			for i := range clients {
				sub := store.Subscribe(
					ctx,
					model.ClientScope{Class: model.ClientDedicatedZTunnel, WorkloadUID: fmt.Sprint(i)},
				)
				sub.Watch(model.SandboxType)
				if i == 0 {
					owner = sub
				}
			}
			variants := []model.Resource{
				sandboxNoticeResource(b, "sandbox", "0", "a"),
				sandboxNoticeResource(b, "sandbox", "0", "b"),
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				next := variants[i%2]
				if _, err := store.Apply([]model.ResourceChange{{Key: next.Key, New: &next}}); err != nil {
					b.Fatal(err)
				}
				<-owner.Updates()
			}
		})
	}
}

func TestPublishedSourceDeletionKeepsOwnerAndNamedDemand(t *testing.T) {
	a := sandboxNoticeResource(t, "sandbox", "a", "v1")
	store := New(newSnapshot(t))
	if _, err := store.Apply([]model.ResourceChange{{Key: a.Key, New: &a}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	owner := store.Subscribe(t.Context(), model.ClientScope{Class: model.ClientDedicatedZTunnel, WorkloadUID: "a"})
	named := store.Subscribe(ctx, model.ClientScope{Class: model.ClientDedicatedZTunnel, WorkloadUID: "b"})
	unrelated := store.Subscribe(t.Context(), model.ClientScope{Class: model.ClientDedicatedZTunnel, WorkloadUID: "c"})
	gateway := store.Subscribe(t.Context(), model.ClientScope{Class: model.ClientAgentioEgress})
	owner.Watch(model.SandboxType)
	named.Watch(model.SandboxType, "sandbox")
	unrelated.Watch(model.SandboxType)
	gateway.Watch(model.SandboxType)
	check := func(wantNamed bool) {
		t.Helper()
		store.NotifyKeys([]model.ResourceKey{a.Key})
		for _, tc := range []struct {
			sub  Subscription
			want bool
		}{{owner, true}, {named, wantNamed}, {unrelated, false}, {gateway, true}} {
			select {
			case <-tc.sub.Updates():
				if !tc.want {
					t.Error("unrelated subscriber notified")
				}
			default:
				if tc.want {
					t.Error("source deletion notification lost")
				}
			}
		}
	}
	check(true)
	if _, err := store.Apply([]model.ResourceChange{{Key: a.Key, Old: &a}}); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []Subscription{owner, named, gateway} {
		select {
		case <-sub.Updates():
		default:
			t.Fatal("published change notification lost")
		}
	}
	store.NotifyKeys([]model.ResourceKey{a.Key})
	select {
	case <-named.Updates():
	default:
		t.Fatal("unpublished named deletion lost")
	}
	select {
	case <-gateway.Updates():
	default:
		t.Fatal("unpublished gateway deletion lost")
	}
	for _, sub := range []Subscription{owner, unrelated} {
		select {
		case <-sub.Updates():
			t.Fatal("unpublished deletion woke unrelated wildcard")
		default:
		}
	}
	if _, err := store.Apply([]model.ResourceChange{{Key: a.Key, New: &a}}); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []Subscription{owner, named, gateway} {
		select {
		case <-sub.Updates():
		default:
			t.Fatal("published change notification lost")
		}
	}
	named.Watch(model.SandboxType)
	check(false)
	named.Watch(model.SandboxType, "sandbox")
	cancel()
	testutil.Eventually(t, func() bool {
		store.mu.RLock()
		defer store.mu.RUnlock()
		return len(store.sandboxSubscribersByName) == 0
	}, "named index released")
	check(false)
}

func TestMixedSandboxNotifications(t *testing.T) {
	store := New(newSnapshot(t))
	subs := map[string]Subscription{}
	for name, scope := range map[string]model.ClientScope{
		"a":       {Class: model.ClientDedicatedZTunnel, WorkloadUID: "a"},
		"b":       {Class: model.ClientDedicatedZTunnel, WorkloadUID: "b"},
		"pending": {Class: model.ClientDedicatedZTunnel, WorkloadUID: "pending"},
		"other":   {Class: model.ClientDedicatedZTunnel, WorkloadUID: "other"},
		"gateway": {Class: model.ClientAgentioEgress},
		"shared":  {Class: model.ClientSharedZTunnel},
	} {
		sub := store.Subscribe(t.Context(), scope)
		sub.Watch(model.AddressType)
		sub.Watch(model.SandboxType)
		subs[name] = sub
	}
	subs["pending"].Watch(model.SandboxType, "sandbox")
	subs["other"].Watch(model.SandboxType, "unrelated")

	check := func(step string, owners ...string) {
		t.Helper()
		want := sets.New("pending", "gateway", "shared")
		want.InsertAll(owners...)
		for name, sub := range subs {
			select {
			case update := <-sub.Updates():
				if !update.Affects(model.AddressType) {
					t.Errorf("%s: %s lost Address update", step, name)
				}
				if name != "gateway" && name != "shared" {
					update = update.ForWorkload(name, store.Snapshot())
				}
				if got, expected := update.Affects(model.SandboxType), want.Contains(name); got != expected {
					t.Errorf("%s: %s Sandbox refresh = %t, want %t", step, name, got, expected)
				}
			default:
				t.Errorf("%s: %s missed update", step, name)
			}
		}
	}

	a := sandboxNoticeResource(t, "sandbox", "a", "one")
	b := sandboxNoticeResource(t, "sandbox", "b", "two")
	address := newSnapshot(t, "a").List(model.AddressType)[0]
	keys := []model.ResourceKey{address.Key, a.Key}
	store.NotifyKeys(keys)
	check("pending name")
	if _, err := store.Apply([]model.ResourceChange{
		{Key: address.Key, New: &address},
		{Key: a.Key, New: &a},
	}); err != nil {
		t.Fatal(err)
	}
	check("create", "a")

	// Start all mailboxes at the same boundary, then split and merge them again.
	store.NotifyType(model.AddressType)
	bound := withReferences(t, address, model.ResourceKey{TypeURL: model.SecurityProfileType, Name: "profile"})
	if _, err := store.Apply([]model.ResourceChange{{Key: address.Key, New: &bound}}); err != nil {
		t.Fatal(err)
	}
	store.NotifyType(model.AddressType)
	check("policy binding", "a")

	if _, err := store.Apply([]model.ResourceChange{
		{Key: address.Key, New: &address},
		{Key: a.Key, New: &b},
	}); err != nil {
		t.Fatal(err)
	}
	check("move", "a", "b")

	store.NotifyKeys(keys)
	store.NotifyType(model.SandboxType)
	check("explicit refresh", "a", "b", "other")
}
