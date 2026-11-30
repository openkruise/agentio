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

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/pkg/cache"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/xds"
)

const sandboxLookupMaxEntries = 10_000

// WithCachingSandboxLookup caches compiled Sandboxes and missing bindings by authenticated
// scope for up to ttl. The last lookup option wins. A non-positive TTL reads fresh on every call.
func WithCachingSandboxLookup(source SandboxSource, ttl time.Duration) Option {
	if ttl <= 0 {
		return WithSandboxLookup(source)
	}
	return func(cmp *composition) {
		entries, err := cache.NewBuilder[sandboxCacheKey, sandboxCacheEntry]().
			WithLRU(sandboxLookupMaxEntries).
			WithTTL(ttl).
			Build()
		if err != nil {
			panic(err) // Both limits are positive here.
		}
		cmp.sandboxLookup = &cachingSandboxLookup{
			compiled: compiledSandboxLookup{source: source},
			entries:  entries,
			flights:  make(map[sandboxCacheKey]*sandboxLookupFlight),
		}
	}
}

type sandboxCacheKey struct {
	scope model.ClientScope
	name  string
}

type sandboxCacheEntry struct {
	payload *sandboxv1.Sandbox
	version string
}

type sandboxLookupFlight struct {
	done  chan struct{}
	entry sandboxCacheEntry
	err   error
}

type cachingSandboxLookup struct {
	compiled compiledSandboxLookup
	entries  *cache.Cache[sandboxCacheKey, sandboxCacheEntry]

	mu      sync.Mutex
	flights map[sandboxCacheKey]*sandboxLookupFlight
}

func (l *cachingSandboxLookup) LookupSandbox(
	ctx context.Context,
	scope model.ClientScope,
	name string,
) (*sandboxv1.Sandbox, string, error) {
	// External sources can use the authenticated gateway or principal as well as its class.
	key := sandboxCacheKey{scope: scope, name: name}
	if entry, found := l.entries.Get(key); found {
		return entry.payload, entry.version, nil
	}
	l.mu.Lock()
	flight := l.flights[key]
	if flight == nil {
		// Canceled RPCs return their admission slots while shared source reads finish.
		if len(l.flights) >= xds.SandboxQueryConcurrency {
			l.mu.Unlock()
			return nil, "", status.Error(codes.ResourceExhausted, "Sandbox source lookup concurrency limit exceeded")
		}
		flight = &sandboxLookupFlight{done: make(chan struct{})}
		l.flights[key] = flight
		go l.fetch(context.WithoutCancel(ctx), key, flight)
	}
	l.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case <-flight.done:
		return flight.entry.payload, flight.entry.version, flight.err
	}
}

func (l *cachingSandboxLookup) fetch(ctx context.Context, key sandboxCacheKey, flight *sandboxLookupFlight) {
	// A previous fetch can publish between the initial cache miss and joining a flight.
	entry, found := l.entries.Get(key)
	if !found {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		payload, version, err := l.compiled.LookupSandbox(ctx, key.scope, key.name)
		flight.err = err
		if err == nil {
			// A nil payload is authoritative absence and earns the same TTL.
			entry = sandboxCacheEntry{payload: payload, version: version}
			l.entries.Set(key, entry)
		}
	}
	flight.entry = entry
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.flights, key)
	close(flight.done)
}
