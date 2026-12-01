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
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/openkruise/agentio/pkg/cache"
)

// ErrInvalidSandbox means the required sandbox identity is empty.
var ErrInvalidSandbox = errors.New("sandbox UID is required")

type poolKey struct {
	tenant  string
	sandbox string
	host    string
	family  Family
}

// PoolResult owns its address slice and includes negative DNS answers.
type PoolResult struct {
	Addresses []netip.Addr
	ExpiresAt time.Time
	NameError bool
	IPv4Error string
	IPv6Error string
}

// Pool bounds the total number of (tenant, sandbox, hostname, family) answers.
// Upstream lookups currently share one transport, but never share cached answers
// or in-flight requests between sandbox identities.
type Pool struct {
	lookup  Lookup
	timeout time.Duration
	cache   *cache.Cache[poolKey, PoolResult]
	flights singleflight.Group
}

// NewPool requires positive capacity. A nil lookup uses system DNS servers.
func NewPool(lookup Lookup, timeout time.Duration, capacity int) (*Pool, error) {
	if capacity <= 0 {
		return nil, errors.New("DNS pool capacity must be positive")
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if lookup == nil {
		lookup = NewTransport(nil, timeout)
	}
	store, err := cache.NewBuilder[poolKey, PoolResult]().WithLRU(capacity).Build()
	if err != nil {
		return nil, err
	}
	return &Pool{lookup: lookup, timeout: timeout, cache: store}, nil
}

// Resolve returns a fresh answer or queries upstream on a miss. Concurrent
// callers of one key share a bounded lookup and can cancel their waits separately.
func (p *Pool) Resolve(ctx context.Context, tenant, sandbox, host string, family Family) (PoolResult, error) {
	if err := ctx.Err(); err != nil {
		return PoolResult{}, err
	}
	if strings.TrimSpace(sandbox) == "" {
		return PoolResult{}, ErrInvalidSandbox
	}
	if family > IPv6Only {
		return PoolResult{}, ErrInvalidFamily
	}
	host, err := normalizeHost(host)
	if err != nil {
		return PoolResult{}, err
	}
	key := poolKey{tenant: tenant, sandbox: sandbox, host: host, family: family}
	if result, ok := p.cache.Get(key); ok {
		result.Addresses = slices.Clone(result.Addresses)
		return result, nil
	}
	// Quoted fields keep opaque identities unambiguous, including separators.
	flightKey := fmt.Sprintf("%q/%q/%q/%d", tenant, sandbox, host, family)
	ready := p.flights.DoChan(flightKey, func() (any, error) {
		if result, ok := p.cache.Get(key); ok {
			return result, nil
		}
		// One caller's cancellation must not fail the other callers sharing this lookup.
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
		defer cancel()
		started := time.Now()
		answer, err := p.lookup.Lookup(lookupCtx, host, family)
		if err != nil {
			return nil, fmt.Errorf("resolve DNS host: %w", err)
		}
		if err := lookupCtx.Err(); err != nil && !answer.partial() {
			return nil, err
		}
		result := PoolResult{
			Addresses: selectAddresses(answer.Addresses, family),
			ExpiresAt: started.Add(max(0, answer.TTL)),
			NameError: answer.NameError,
			IPv4Error: answer.IPv4Error,
			IPv6Error: answer.IPv6Error,
		}
		if !answer.partial() {
			p.cache.SetWithExpiration(key, result, result.ExpiresAt)
		}
		return result, nil
	})
	select {
	case <-ctx.Done():
		return PoolResult{}, ctx.Err()
	case completed := <-ready:
		if completed.Err != nil {
			return PoolResult{}, completed.Err
		}
		result := completed.Val.(PoolResult)
		result.Addresses = slices.Clone(result.Addresses)
		return result, nil
	}
}
