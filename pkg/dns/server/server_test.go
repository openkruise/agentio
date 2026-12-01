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
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	dnsv1 "github.com/openkruise/agentio/api/dns/v1"
	"github.com/openkruise/agentio/pkg/dns"
)

func TestGRPCToDNS(t *testing.T) {
	var queries atomic.Int32
	var ipv6Recovered atomic.Bool
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	upstream := &mdns.Server{
		PacketConn:        packet,
		NotifyStartedFunc: func() { close(started) },
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, request *mdns.Msg) {
			queries.Add(1)
			response := new(mdns.Msg)
			response.SetReply(request)
			question := request.Question[0]
			if question.Name == "missing.example." {
				response.Rcode = mdns.RcodeNameError
				response.Ns = []mdns.RR{&mdns.SOA{
					Hdr:    mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 60},
					Ns:     "ns.example.",
					Mbox:   "hostmaster.example.",
					Minttl: 30,
				}}
			} else if question.Name == "partial.example." && question.Qtype == mdns.TypeAAAA && !ipv6Recovered.Load() {
				response.Rcode = mdns.RcodeServerFailure
			} else if question.Name == "partial-v4.example." && question.Qtype == mdns.TypeA {
				response.Rcode = mdns.RcodeServerFailure
			} else if question.Qtype == mdns.TypeA {
				response.Answer = []mdns.RR{&mdns.A{
					Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.7"),
				}}
			} else {
				response.Answer = []mdns.RR{&mdns.AAAA{
					Hdr:  mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("2001:db8::7"),
				}}
			}
			if err := w.WriteMsg(response); err != nil {
				t.Errorf("DNS response: %v", err)
			}
		})}
	upstreamDone := make(chan error, 1)
	go func() { upstreamDone <- upstream.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		if err := upstream.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-upstreamDone; err != nil {
			t.Error(err)
		}
	})
	pool, err := dns.NewPool(dns.NewTransport([]string{packet.LocalAddr().String()}, time.Second), time.Second, 100)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	dnsv1.RegisterDNSServiceServer(server, New(pool))
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-serverDone; err != nil {
			t.Error(err)
		}
	})
	connection, err := grpc.NewClient(
		listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := connection.Close(); err != nil {
			t.Error(err)
		}
	})
	client := dnsv1.NewDNSServiceClient(connection)
	request := &dnsv1.ResolveRequest{Sandbox: &dnsv1.SandboxIdentity{Uid: "kruise:a"}, Hostname: "EXAMPLE.com."}
	first, err := client.Resolve(t.Context(), request)
	if err != nil || first.GetError() != nil || len(first.GetAddresses()) != 2 || first.Addresses[0] != "192.0.2.7" ||
		first.Addresses[1] != "2001:db8::7" {
		t.Fatalf("dual stack over gRPC: %v, %v", first, err)
	}
	second, err := client.Resolve(t.Context(), request)
	if err != nil || !first.ExpiresAt.AsTime().Equal(second.GetExpiresAt().AsTime()) || queries.Load() != 2 {
		t.Fatalf("cache over gRPC: %v, %v, queries %d", second, err, queries.Load())
	}
	request.Sandbox.Uid = "kruise:b"
	if _, err := client.Resolve(t.Context(), request); err != nil || queries.Load() != 4 {
		t.Fatalf("sandbox isolation: %v, queries %d", err, queries.Load())
	}
	request.Hostname = "missing.example"
	for _, family := range []dnsv1.AddressFamily{dnsv1.AddressFamily_DUAL_STACK, dnsv1.AddressFamily_IPV4_ONLY} {
		request.Family = family
		for range 2 {
			answer, err := client.Resolve(t.Context(), request)
			issue := answer.GetError()
			if err != nil || len(answer.GetAddresses()) != 0 ||
				issue.GetCode() != dnsv1.ResolveErrorCode_NAME_NOT_FOUND ||
				issue.Family != nil || issue.GetMessage() == "" {
				t.Fatalf("NXDOMAIN for %v over gRPC: %v, %v", family, answer, err)
			}
		}
	}
	if queries.Load() != 7 {
		t.Fatalf("negative answer was not cached: queries %d", queries.Load())
	}
	request.Family = dnsv1.AddressFamily_DUAL_STACK
	request.Hostname = "partial.example"
	for range 2 {
		answer, err := client.Resolve(t.Context(), request)
		issue := answer.GetError()
		if err != nil || len(answer.GetAddresses()) != 1 || answer.Addresses[0] != "192.0.2.7" ||
			issue.GetFamily() != dnsv1.AddressFamily_IPV6_ONLY || issue.GetMessage() == "" ||
			issue.GetCode() != dnsv1.ResolveErrorCode_LOOKUP_FAILED {
			t.Fatalf("partial gRPC answer: %v, %v", answer, err)
		}
	}
	if queries.Load() != 11 {
		t.Fatalf("partial answer was cached: queries %d", queries.Load())
	}
	ipv6Recovered.Store(true)
	for range 2 {
		answer, err := client.Resolve(t.Context(), request)
		if err != nil || len(answer.GetAddresses()) != 2 || answer.GetError() != nil {
			t.Fatalf("gRPC recovery: %v, %v", answer, err)
		}
	}
	if queries.Load() != 13 {
		t.Fatalf("recovered answer was not cached: queries %d", queries.Load())
	}
	request.Hostname = "partial-v4.example"
	answer, err := client.Resolve(t.Context(), request)
	issue := answer.GetError()
	if err != nil || len(answer.GetAddresses()) != 1 || answer.Addresses[0] != "2001:db8::7" ||
		issue.GetFamily() != dnsv1.AddressFamily_IPV4_ONLY || issue.GetMessage() == "" ||
		issue.GetCode() != dnsv1.ResolveErrorCode_LOOKUP_FAILED {
		t.Fatalf("partial IPv6 gRPC answer: %v, %v", answer, err)
	}
	for _, invalid := range []*dnsv1.ResolveRequest{
		{},
		{Sandbox: &dnsv1.SandboxIdentity{Uid: " "}, Hostname: "example.com"},
		{Sandbox: request.Sandbox, Hostname: "example.com", Family: dnsv1.AddressFamily(256)},
		{Sandbox: request.Sandbox, Hostname: "bad/name"},
	} {
		if _, err := client.Resolve(t.Context(), invalid); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid request: %v", err)
		}
	}
}

func TestUpstreamGRPCStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{
		{context.Canceled, codes.Canceled},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
		{errors.New("SERVFAIL"), codes.Unavailable},
	} {
		pool, err := dns.NewPool(dns.LookupFunc(func(context.Context, string, dns.Family) (dns.LookupResult, error) {
			return dns.LookupResult{}, tc.err
		}), time.Second, 1)
		if err != nil {
			t.Fatal(err)
		}
		_, err = New(pool).Resolve(t.Context(), &dnsv1.ResolveRequest{
			Sandbox:  &dnsv1.SandboxIdentity{Uid: "a"},
			Hostname: "example.com",
		})
		if status.Code(err) != tc.code {
			t.Fatalf("error %v: got %v, want %v", tc.err, err, tc.code)
		}
	}
}
