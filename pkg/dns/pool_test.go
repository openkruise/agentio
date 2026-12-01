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

package dns

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoolIsolationAndNormalization(t *testing.T) {
	var calls atomic.Int32
	pool, err := NewPool(LookupFunc(func(_ context.Context, _ string, family Family) (LookupResult, error) {
		id := calls.Add(1)
		address := netip.AddrFrom4([4]byte{192, 0, 2, byte(id)})
		if family == IPv6Only {
			address = netip.MustParseAddr("2001:db8::1")
		}
		return LookupResult{Addresses: []netip.Addr{address}, TTL: time.Minute}, nil
	}), time.Second, 100)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	first, err := pool.Resolve(ctx, "view-a", "Example.COM.", IPv4Only)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []poolKey{
		{scope: "view-a", host: "example.com", family: IPv4Only},
		{scope: "view-b", host: "example.com", family: IPv4Only},
		{scope: "view-a", host: "other.example", family: IPv4Only},
		{scope: "view-a", host: "example.com", family: IPv6Only},
	} {
		result, err := pool.Resolve(ctx, query.scope, query.host, query.family)
		if err != nil || len(result.Addresses) != 1 {
			t.Fatalf("resolve %+v: %+v, %v", query, result, err)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("upstream calls = %d, want 4 independent keys", calls.Load())
	}
	first.Addresses[0] = netip.MustParseAddr("192.0.2.99")
	got, err := pool.Resolve(ctx, "view-a", "example.com", IPv4Only)
	if err != nil || got.Addresses[0].String() != "192.0.2.1" || !got.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("cache ownership/deadline changed: %+v, %v", got, err)
	}
}

func TestPoolTTLAndNegativeAnswers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer LookupResult
		wait   time.Duration
		calls  int32
	}{
		{"positive", LookupResult{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, TTL: time.Minute}, 0, 1},
		{"nxdomain", LookupResult{NameError: true, TTL: time.Minute}, 0, 1},
		{"nodata", LookupResult{TTL: time.Minute}, 0, 1},
		{"zero ttl", LookupResult{}, 0, 2},
		{"expired", LookupResult{TTL: 10 * time.Millisecond}, 20 * time.Millisecond, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			pool, err := NewPool(LookupFunc(func(context.Context, string, Family) (LookupResult, error) {
				calls.Add(1)
				return tc.answer, nil
			}), time.Second, 8)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				if i == 1 && tc.wait > 0 {
					time.Sleep(tc.wait)
				}
				result, err := pool.Resolve(t.Context(), "a", "example.com", IPv4Only)
				if err != nil || result.NameError != tc.answer.NameError {
					t.Fatalf("resolve: %+v, %v", result, err)
				}
			}
			if calls.Load() != tc.calls {
				t.Fatalf("calls = %d, want %d", calls.Load(), tc.calls)
			}
		})
	}
}

func TestPoolCoalescingByScopeAndCancellation(t *testing.T) {
	const scope, host = "bc\x00/view", "api.example"
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	pool, err := NewPool(LookupFunc(func(ctx context.Context, _ string, _ Family) (LookupResult, error) {
		if calls.Add(1) != 1 {
			return LookupResult{TTL: time.Minute}, nil
		}
		close(started)
		select {
		case <-release:
			return LookupResult{TTL: time.Minute}, nil
		case <-ctx.Done():
			return LookupResult{}, ctx.Err()
		}
	}), time.Second, 8)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := pool.Resolve(ctx, scope, host, IPv4Only)
		done <- err
	}()
	<-started
	// These keys must resolve while the first lookup is blocked. The second
	// has the same concatenated host and scope if their boundary is lost.
	for _, key := range []poolKey{
		{"other", host, IPv4Only},
		{"c\x00/view", host + "b", IPv4Only},
		{scope, host, IPv6Only},
	} {
		if _, err := pool.Resolve(t.Context(), key.scope, key.host, key.family); err != nil {
			t.Errorf("independent lookup for %+v: %v", key, err)
		}
	}
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			if _, err := pool.Resolve(t.Context(), scope, host, IPv4Only); err != nil {
				t.Errorf("shared lookup: %v", err)
			}
		})
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(release)
	workers.Wait()
	if calls.Load() != 4 {
		t.Fatalf("upstream calls = %d, want one per distinct key", calls.Load())
	}
}

func TestPoolEvictionFailuresAndValidation(t *testing.T) {
	var calls atomic.Int32
	fail := false
	pool, err := NewPool(LookupFunc(func(context.Context, string, Family) (LookupResult, error) {
		calls.Add(1)
		if fail {
			return LookupResult{}, errors.New("upstream failed")
		}
		return LookupResult{TTL: time.Minute}, nil
	}), time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"a", "b", "a"} {
		if _, err := pool.Resolve(t.Context(), scope, "example.com", IPv4Only); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 3 || pool.cache.Len() != 1 {
		t.Fatalf("bounded LRU: calls %d, size %d", calls.Load(), pool.cache.Len())
	}
	fail = true
	for range 2 {
		if _, err := pool.Resolve(t.Context(), "c", "example.com", IPv4Only); err == nil {
			t.Fatal("upstream error was swallowed")
		}
	}
	if calls.Load() != 5 {
		t.Fatal("upstream errors were cached")
	}
	for _, query := range []poolKey{
		{scope: "a", host: "*.example.com", family: IPv4Only},
		{scope: "a", host: "example.com", family: Family(99)},
	} {
		if _, err := pool.Resolve(t.Context(), query.scope, query.host, query.family); err == nil {
			t.Fatalf("accepted invalid query: %+v", query)
		}
	}
	if calls.Load() != 5 {
		t.Fatal("invalid query reached upstream")
	}
}

func TestPoolLookupTimeout(t *testing.T) {
	pool, err := NewPool(LookupFunc(func(ctx context.Context, _ string, _ Family) (LookupResult, error) {
		<-ctx.Done()
		return LookupResult{}, ctx.Err()
	}), 10*time.Millisecond, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Resolve(t.Context(), "a", "example.com", IPv4Only); !errors.Is(
		err,
		context.DeadlineExceeded,
	) {
		t.Fatalf("upstream deadline: %v", err)
	}
}
