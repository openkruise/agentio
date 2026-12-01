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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type stringQuery struct {
	read     func(context.Context, string) (proto.Message, time.Duration, error)
	compiles atomic.Int64
}

func (q *stringQuery) Read(ctx context.Context, name string) (proto.Message, time.Duration, error) {
	return q.read(ctx, name)
}

func (q *stringQuery) Compile(_ string, body proto.Message) (any, error) {
	q.compiles.Add(1)
	value := body.(*wrapperspb.StringValue).Value
	if value == "invalid" {
		return nil, errors.New("invalid policy")
	}
	return value, nil
}

func TestQueryRefreshesExactKey(t *testing.T) {
	var calls int
	var backendErr error
	content, ttl := "before", time.Second
	query := &stringQuery{read: func(_ context.Context, _ string) (proto.Message, time.Duration, error) {
		calls++
		return wrapperspb.String(content), ttl, backendErr
	}}
	var rejected bool
	watch := Watch{
		TypeURL:  testType,
		Query:    query,
		OnChange: func(_ string, _ *Resource, err error) { rejected = err != nil },
	}
	withSubscriptionClient(t, watch, func(t *testing.T, c *Client) {
		lease := acquire(t, c, "uid/r1")
		get := func() *Resource {
			t.Helper()
			r, err := lease.Demand(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		sent := map[string]map[string]*subscription{}
		if len(c.initialRequests(sent)) != 0 || len(c.pendingRequests(sent)) != 0 {
			t.Fatal("query created an ADS interest")
		}
		first := get()
		c.reset()
		if get() != first || first.Value != "before" || calls != 1 || !c.Snapshot().Usable(testType) {
			t.Fatal("exact resource lost on cache hit or ADS reset")
		}
		time.Sleep(ttl)
		ttl = 2 * time.Second
		if get() != first || calls != 2 || query.compiles.Load() != 1 {
			t.Fatal("changing only the TTL recompiled the policy")
		}
		time.Sleep(ttl)
		content = "invalid"
		if _, err := lease.Demand(t.Context()); err == nil || !rejected {
			t.Fatal("invalid refresh was accepted")
		}
		content = "before"
		if get() != first || rejected || query.compiles.Load() != 2 {
			t.Fatal("returning to the admitted body did not clear rejection")
		}
		time.Sleep(ttl)
		backendErr = ErrNotFound
		for range 2 {
			if _, err := lease.Demand(t.Context()); !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
		}
		if calls != 6 {
			t.Fatal("failed read was cached", calls)
		}
		content, backendErr = "next", nil
		if get().Value != content || calls != 7 {
			t.Fatal("refresh did not publish the new policy")
		}
		lease.Release()
		if len(c.Snapshot().Resources[testType]) != 0 {
			t.Fatal("final release retained policy")
		}
	})
}

func TestQueryCoalescesIndependentWaiters(t *testing.T) {
	var calls atomic.Int32
	var gate chan struct{}
	query := &stringQuery{read: func(ctx context.Context, name string) (proto.Message, time.Duration, error) {
		calls.Add(1)
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-gate:
		}
		return wrapperspb.String(name), 0, nil
	}}
	withSubscriptionClient(t, Watch{TypeURL: testType, Query: query}, func(t *testing.T, c *Client) {
		gate = make(chan struct{})
		abandoned, retained := acquire(t, c, "uid"), acquire(t, c, "uid")
		wait := func(ctx context.Context, s *Subscription) <-chan error {
			ch := make(chan error, 1)
			go func() {
				_, err := s.Demand(ctx)
				ch <- err
			}()
			return ch
		}
		old := wait(t.Context(), abandoned)
		short, cancel := context.WithCancel(t.Context())
		shortWait := wait(short, retained)
		var shared []<-chan error
		for range 16 {
			shared = append(shared, wait(t.Context(), retained))
		}
		synctest.Wait()
		abandoned.Release()
		cancel()
		synctest.Wait()
		if err := <-old; !errors.Is(err, ErrReleased) {
			t.Fatal(err)
		}
		if err := <-shortWait; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(gate)
		for _, ch := range shared {
			if err := <-ch; err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 1 {
			t.Fatal(calls.Load())
		}
		if _, err := retained.Demand(t.Context()); err != nil || calls.Load() != 2 {
			t.Fatal("zero TTL must refetch", err, calls.Load())
		}
		retained.Release()
	})
}
