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
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func BenchmarkPoolResolve(b *testing.B) {
	answer := LookupResult{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")}, TTL: time.Hour}
	b.Run("Hit", func(b *testing.B) {
		var scopes [1024]string
		var lookups atomic.Int64
		pool, err := NewPool(LookupFunc(func(context.Context, string, Family) (LookupResult, error) {
			lookups.Add(1)
			return answer, nil
		}), time.Second, len(scopes))
		if err != nil {
			b.Fatal(err)
		}
		ctx := b.Context()
		for i := range scopes {
			scopes[i] = strconv.Itoa(i)
			if _, err := pool.Resolve(ctx, scopes[i], "api.example", IPv4Only); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			i := 0
			for pb.Next() {
				if _, err := pool.Resolve(ctx, scopes[i], "api.example", IPv4Only); err != nil {
					b.Error(err)
					return
				}
				i = (i + 1) % len(scopes)
			}
		})
		b.StopTimer()
		if n := lookups.Load(); n != int64(len(scopes)) {
			b.Fatalf("unexpected upstream lookups after warmup: %d", n-int64(len(scopes)))
		}
	})
	b.Run("Miss", func(b *testing.B) {
		var lookups, workers atomic.Int64
		pool, err := NewPool(LookupFunc(func(context.Context, string, Family) (LookupResult, error) {
			lookups.Add(1)
			return answer, nil
		}), time.Second, 1)
		if err != nil {
			b.Fatal(err)
		}
		// Each worker alternates two keys in its own scope. A one-entry cache
		// forces every call through lookup, insertion and eviction.
		hosts := [...]string{"a.example", "b.example"}
		ctx := b.Context()
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			scope := strconv.FormatInt(workers.Add(1), 10)
			i := 0
			for pb.Next() {
				if _, err := pool.Resolve(ctx, scope, hosts[i], IPv4Only); err != nil {
					b.Error(err)
					return
				}
				i = 1 - i
			}
		})
		b.StopTimer()
		if n := lookups.Load(); n != int64(b.N) {
			b.Fatalf("upstream lookups = %d, want %d", n, b.N)
		}
	})
}

func BenchmarkTransportLookup(b *testing.B) {
	address := startResilienceDNS(b, func(request *mdns.Msg, _ bool) *mdns.Msg {
		return resilienceAnswer(request)
	})
	transport := NewTransport([]string{address}, time.Second)
	for _, tc := range []struct {
		name      string
		family    Family
		addresses int
	}{{"IPv4", IPv4Only, 1}, {"DualStack", DualStack, 2}} {
		b.Run(tc.name, func(b *testing.B) {
			ctx := b.Context()
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					answer, err := transport.Lookup(ctx, "api.example", tc.family)
					if err != nil || len(answer.Addresses) != tc.addresses || answer.partial() {
						b.Errorf("incomplete DNS answer: %+v, %v", answer, err)
						return
					}
				}
			})
		})
	}
}
