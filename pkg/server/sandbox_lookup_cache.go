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

package server

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/pkg/cache"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/xds"
)

const sandboxLookupMaxEntries = 10_000

func newSandboxLookup(source SandboxSource, ttl time.Duration) xds.SandboxLookup {
	compiled := compiledSandboxLookup{source}
	if ttl <= 0 {
		return compiled
	}
	entries, err := cache.NewBuilder[sandboxCacheKey, cachedSandboxPolicy]().
		WithLRU(sandboxLookupMaxEntries).
		Build()
	if err != nil {
		panic(err) // The capacity is a positive constant.
	}
	return &cachingSandboxLookup{
		compiledSandboxLookup: compiled,
		entries:               entries,
		ttl:                   ttl,
		flights:               make(map[sandboxCacheKey]*sandboxLookupFlight),
	}
}

type sandboxCacheKey struct {
	scope          model.ClientScope
	instanceUID    string
	policyRevision string
}

type cachedSandboxPolicy struct {
	policy  *sandboxv1.GetSandboxPolicyResponse
	expires time.Time
}

// Each caller gets the remaining lifetime of this entry, including callers
// that shared a fetch and were scheduled after its completion.
func (entry cachedSandboxPolicy) response() *sandboxv1.GetSandboxPolicyResponse {
	if entry.policy == nil {
		return nil
	}
	return &sandboxv1.GetSandboxPolicyResponse{
		Extensions:     entry.policy.Extensions,
		PolicyRevision: entry.policy.PolicyRevision,
		CacheTtl:       durationpb.New(max(0, time.Until(entry.expires))),
	}
}

type sandboxLookupFlight struct {
	done  chan struct{}
	entry cachedSandboxPolicy
	err   error
}

type cachingSandboxLookup struct {
	compiledSandboxLookup
	entries *cache.Cache[sandboxCacheKey, cachedSandboxPolicy]
	ttl     time.Duration

	mu      sync.Mutex
	flights map[sandboxCacheKey]*sandboxLookupFlight
}

func (l *cachingSandboxLookup) LookupSandboxPolicy(
	ctx context.Context,
	scope model.ClientScope,
	instanceUID, policyRevision string,
) (*sandboxv1.GetSandboxPolicyResponse, error) {
	key := sandboxCacheKey{scope: scope, instanceUID: instanceUID, policyRevision: policyRevision}
	if entry, found := l.entries.Get(key); found {
		return entry.response(), nil
	}
	l.mu.Lock()
	flight := l.flights[key]
	if flight == nil {
		// Canceled RPCs return their admission slots while shared source reads finish.
		if len(l.flights) >= xds.SandboxQueryConcurrency {
			l.mu.Unlock()
			return nil, status.Error(codes.ResourceExhausted, "Sandbox policy lookup concurrency limit exceeded")
		}
		flight = &sandboxLookupFlight{done: make(chan struct{})}
		l.flights[key] = flight
		go l.fetch(context.WithoutCancel(ctx), key, flight)
	}
	l.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-flight.done:
		return flight.entry.response(), flight.err
	}
}

func (l *cachingSandboxLookup) fetch(ctx context.Context, key sandboxCacheKey, flight *sandboxLookupFlight) {
	// A previous fetch can publish between the initial cache miss and joining a flight.
	entry, found := l.entries.Get(key)
	if !found {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		policy, err := l.compiledSandboxLookup.LookupSandboxPolicy(ctx, key.scope, key.instanceUID, key.policyRevision)
		flight.err = err
		if err == nil && policy != nil {
			entry = cachedSandboxPolicy{policy: policy, expires: time.Now().Add(l.ttl)}
			l.entries.SetWithExpiration(key, entry, entry.expires)
		}
	}
	flight.entry = entry
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.flights, key)
	close(flight.done)
}
