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

package main

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	dnsv1 "github.com/openkruise/agentio/api/dns/v1"
	"github.com/openkruise/agentio/pkg/dns"
)

func BenchmarkGRPCResolveHit(b *testing.B) {
	var lookups atomic.Int64
	pool, err := dns.NewPool(dns.LookupFunc(func(context.Context, string, dns.Family) (dns.LookupResult, error) {
		lookups.Add(1)
		return dns.LookupResult{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")}, TTL: time.Hour}, nil
	}), time.Second, 1)
	if err != nil {
		b.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	server, _ := newGRPCServer(pool)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	b.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil {
			b.Error(err)
		}
	})
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := conn.Close(); err != nil {
			b.Error(err)
		}
	})
	client := dnsv1.NewDNSServiceClient(conn)
	req := &dnsv1.ResolveRequest{
		Sandbox:  &dnsv1.SandboxIdentity{Uid: "bench"},
		Hostname: "api.example",
		Family:   dnsv1.AddressFamily_IPV4_ONLY,
	}
	ctx := b.Context()
	if _, err := client.Resolve(ctx, req); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			response, err := client.Resolve(ctx, req)
			if err != nil || len(response.GetAddresses()) != 1 || response.Addresses[0] != "192.0.2.7" {
				b.Errorf("unexpected DNS response: %v, %v", response, err)
				return
			}
		}
	})
	b.StopTimer()
	if n := lookups.Load(); n != 1 {
		b.Fatalf("upstream lookups = %d, want one warmup lookup", n)
	}
}
