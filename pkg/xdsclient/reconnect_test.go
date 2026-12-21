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

package xdsclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestReconnectGraceDoesNotReplayIdleSubscriptions(t *testing.T) {
	withSubscriptionClient(t, Watch{TypeURL: testType, ReconnectGrace: 5 * time.Second}, func(t *testing.T, c *Client) {
		const count = 10000
		value, err := anypb.New(wrapperspb.String("old"))
		if err != nil {
			t.Fatal(err)
		}
		resources := make([]*discovery.Resource, count)
		leases := make([]*Subscription, count)
		for i := range count {
			name := fmt.Sprintf("workload-%05d", i)
			leases[i] = acquire(t, c, name)
			resources[i] = &discovery.Resource{Name: name, Resource: value}
		}
		defer func() {
			for _, lease := range leases {
				lease.Release()
			}
		}()
		if err = c.apply(&discovery.DeltaDiscoveryResponse{TypeUrl: testType, Resources: resources}); err != nil {
			t.Fatal(err)
		}
		c.reset()
		sent := map[string]map[string]*subscription{}
		initial := c.initialRequests(sent)
		if !slices.Equal(initial[0].ResourceNamesSubscribe, []string{"*"}) ||
			!slices.Equal(initial[0].ResourceNamesUnsubscribe, []string{"*"}) {
			t.Fatalf("replayed idle resources: %v", initial)
		}
		// An empty initial response acknowledges the type, not all retained names.
		if err = c.apply(&discovery.DeltaDiscoveryResponse{TypeUrl: testType}); err != nil {
			t.Fatal(err)
		}
		if len(c.Snapshot().Resources[testType]) != count {
			t.Fatal("initial response discarded grace values")
		}
		var group sync.WaitGroup
		for range 64 {
			group.Go(func() {
				got, err := leases[0].Demand(t.Context())
				if err != nil || got.Value.(*anypb.Any).GetValue() == nil {
					t.Errorf("hot grace demand: %v %v", got, err)
				}
			})
		}
		group.Wait()
		requests := c.pendingRequests(sent)
		if len(requests) != 1 || !slices.Equal(requests[0].ResourceNamesSubscribe, []string{"workload-00000"}) {
			t.Fatalf("hot demand did not coalesce: %v", requests)
		}
		publishString(t, c, "workload-00000", "fresh")
		before := c.Snapshot()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		after := c.Snapshot()
		if len(after.Resources[testType]) != 1 || after.Resources[testType]["workload-00000"] == nil {
			t.Fatal("expiry retained idle data or lost refreshed data")
		}
		select {
		case <-before.Changed:
		default:
			t.Fatal("expiry did not invalidate snapshots")
		}
		if len(c.pendingRequests(sent)) != 0 {
			t.Fatal("expiry replayed idle subscriptions")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := leases[1].Demand(ctx)
			done <- err
		}()
		synctest.Wait()
		requests = c.pendingRequests(sent)
		if len(requests) != 1 || !slices.Equal(requests[0].ResourceNamesSubscribe, []string{"workload-00001"}) {
			t.Fatalf("expired resource not demanded: %v", requests)
		}
		time.Sleep(time.Second)
		if err = <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expired resource served: %v", err)
		}
	})
}

func TestReconnectGraceDeadlineSurvivesPartialSyncAndRetries(t *testing.T) {
	withSubscriptionClient(t, Watch{TypeURL: testType, ReconnectGrace: 5 * time.Second}, func(t *testing.T, c *Client) {
		a, b := acquire(t, c, "a"), acquire(t, c, "b")
		defer a.Release()
		defer b.Release()
		publishString(t, c, "a", "old")
		publishString(t, c, "b", "old")
		c.reset()
		deadline := c.types[testType].graceUntil
		time.Sleep(2 * time.Second)
		publishString(t, c, "b", "fresh")
		time.Sleep(time.Second)
		c.reset()
		if c.types[testType].graceUntil != deadline {
			t.Fatal("partial synchronization extended grace")
		}
		for range 3 {
			c.reset()
		}
		if _, err := a.Demand(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, usable := c.Observe(testType); usable || len(c.Snapshot().Resources[testType]) != 0 {
			t.Fatal("old values survived the original deadline")
		}
		// No successful refresh means failed retries cannot create another window.
		c.reset()
		if !c.types[testType].graceUntil.IsZero() {
			t.Fatal("retry restarted grace")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := beginDemand(ctx, c, "a")
		time.Sleep(time.Second)
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("outage lookup: %v", err)
		}
	})
}

func TestReconnectGraceDeletionNeverFallsBack(t *testing.T) {
	withSubscriptionClient(
		t,
		Watch{
			TypeURL:        testType,
			ReconnectGrace: 5 * time.Second,
			OnDelete:       func(string) DeleteAction { return ReleaseSubscription },
		},
		func(t *testing.T, c *Client) {
			lease := acquire(t, c, "a")
			defer lease.Release()
			publishString(t, c, "a", "old", "alias")
			c.reset()
			removeNames(t, c, "a")
			if _, err := lease.Demand(t.Context()); !errors.Is(err, ErrNotFound) {
				t.Fatalf("deleted generation: %v", err)
			}
			view := c.Snapshot()
			if view.Resources[testType]["a"] != nil || c.types[testType].aliases["alias"] != "" {
				t.Fatal("deletion retained stale value or alias")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			done := beginDemand(ctx, c, "a")
			select {
			case err := <-done:
				t.Fatalf("new demand reused deleted value: %v", err)
			default:
			}
			publishString(t, c, "a", "recreated")
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		},
	)
}

func TestReconnectGraceExpiresUnrefreshedMisses(t *testing.T) {
	withSubscriptionClient(t, Watch{TypeURL: testType, ReconnectGrace: 5 * time.Second}, func(t *testing.T, c *Client) {
		old := acquire(t, c, "old")
		fresh := acquire(t, c, "fresh")
		defer old.Release()
		defer fresh.Release()
		removeNames(t, c, "old", "fresh")
		c.reset()
		removeNames(t, c, "fresh")
		if _, err := old.Demand(t.Context()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing resource during grace: %v", err)
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if _, err := fresh.Demand(t.Context()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("lost refreshed removal: %v", err)
		}
		done := beginDemand(t.Context(), c, "old")
		select {
		case err := <-done:
			t.Fatalf("served an expired removal: %v", err)
		default:
		}
		publishString(t, c, "old", "created")
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestReconnectGraceRefreshesAlias(t *testing.T) {
	watch := Watch{TypeURL: testType, ReconnectGrace: 5 * time.Second}
	for _, update := range []string{"deleted", "reassigned"} {
		t.Run(update, func(t *testing.T) {
			withSubscriptionClient(t, watch, func(t *testing.T, c *Client) {
				alias := acquire(t, c, "ns/pod")
				other := acquire(t, c, "other")
				defer alias.Release()
				publishString(t, c, "old-uid", "old", "ns/pod", "other")
				c.reset()
				if _, err := alias.Demand(t.Context()); err != nil {
					t.Fatalf("missing retained alias: %v", err)
				}
				if update == "deleted" {
					removeNames(t, c, "ns/pod")
					if _, err := alias.Demand(t.Context()); !errors.Is(err, ErrNotFound) {
						t.Fatalf("explicit removal returned stale alias: %v", err)
					}
				} else {
					publishString(t, c, "new-uid", "new", "ns/pod")
					got, err := alias.Demand(t.Context())
					if err != nil || got != c.types[testType].resources["new-uid"] {
						t.Fatalf("reassigned alias: %v %v", got, err)
					}
					publishString(t, c, "another-uid", "another", "ns/pod")
					if _, err := alias.Demand(t.Context()); err == nil {
						t.Fatal("two current owners must remain ambiguous")
					}
				}
				if got, err := other.Demand(t.Context()); err != nil || got != c.types[testType].resources["old-uid"] {
					t.Fatalf("lost unrelated alias during grace: %v %v", got, err)
				}
				other.Release()
				if c.types[testType].resources["old-uid"] != nil {
					t.Fatal("stale alias retained its old owner after last release")
				}
			})
		})
	}
}

func TestReconnectGraceReplacesSharedAliasOwners(t *testing.T) {
	withSubscriptionClient(t, Watch{TypeURL: testType, ReconnectGrace: 5 * time.Second}, func(t *testing.T, c *Client) {
		alias := acquire(t, c, "shared")
		defer alias.Release()
		retained := acquire(t, c, "retained")
		defer retained.Release()
		publishString(t, c, "orphan", "old", "shared")
		publishString(t, c, "retained", "old", "shared")
		c.reset()
		publishString(t, c, "replacement", "new", "shared")
		resources := c.types[testType].resources
		if got, err := alias.Demand(t.Context()); err != nil || got != resources["replacement"] {
			t.Fatalf("reassigned alias: %v %v", got, err)
		}
		if resources["orphan"] != nil || resources["retained"] == nil {
			t.Fatal("only the directly subscribed owner should remain in grace")
		}

		// Current owners can arrive in separate deltas before grace expires.
		publishString(t, c, "retained", "new", "shared")
		publishString(t, c, "another", "new", "shared")
		if got := len(c.types[testType].sharedAliases["shared"]); got != 3 {
			t.Fatalf("shared owners across deltas = %d, want 3", got)
		}
		c.reset()
		publishString(t, c, "retained", "latest", "shared")
		if got, err := alias.Demand(t.Context()); err != nil || got != resources["retained"] {
			t.Fatalf("alias after second reconnect: %v %v", got, err)
		}
	})
}

func TestReconnectGracePreservesPendingWaiters(t *testing.T) {
	withSubscriptionClient(t, Watch{TypeURL: testType, ReconnectGrace: 5 * time.Second}, func(t *testing.T, c *Client) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := beginDemand(ctx, c, "cold")
		c.reset()
		initial := c.initialRequests(map[string]map[string]*subscription{})
		if !slices.Equal(initial[0].ResourceNamesSubscribe, []string{"cold"}) {
			t.Fatalf("pending waiter lost: %v", initial)
		}
		publishString(t, c, "cold", "fresh")
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
