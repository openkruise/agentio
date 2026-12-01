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
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// A nil response models a server that accepts queries but never answers.
func startResilienceDNS(t *testing.T, handler func(*mdns.Msg, bool) *mdns.Msg) string {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		if err := tcp.Close(); err != nil {
			t.Error(err)
		}
		t.Fatal(err)
	}
	for _, server := range []*mdns.Server{{Listener: tcp}, {PacketConn: udp}} {
		ready, done := make(chan struct{}), make(chan error, 1)
		server.NotifyStartedFunc = func() { close(ready) }
		server.Handler = mdns.HandlerFunc(func(w mdns.ResponseWriter, request *mdns.Msg) {
			if response := handler(request, w.LocalAddr().Network() == "tcp"); response != nil {
				if err := w.WriteMsg(response); err != nil {
					t.Errorf("write DNS response: %v", err)
				}
			}
		})
		go func() { done <- server.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() {
			if err := server.Shutdown(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	return tcp.Addr().String()
}

func resilienceAnswer(request *mdns.Msg) *mdns.Msg {
	response := new(mdns.Msg)
	response.SetReply(request)
	question := request.Question[0]
	if question.Qtype == mdns.TypeA {
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.7"),
		}}
	} else {
		response.Answer = []mdns.RR{&mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 30},
			AAAA: net.ParseIP("2001:db8::7"),
		}}
	}
	return response
}

func TestDualStackPartialFailureAndRecovery(t *testing.T) {
	for _, failedType := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		for _, failure := range []string{"SERVFAIL", "timeout", "NXDOMAIN"} {
			t.Run(mdns.TypeToString[failedType]+"/"+failure, func(t *testing.T) {
				var recovered atomic.Bool
				address := startResilienceDNS(t, func(request *mdns.Msg, _ bool) *mdns.Msg {
					response := resilienceAnswer(request)
					if request.Question[0].Qtype == failedType && !recovered.Load() {
						if failure == "timeout" {
							return nil
						}
						response.Answer = nil
						response.Rcode = mdns.StringToRcode[failure]
					}
					return response
				})
				transport := NewTransport([]string{address}, 100*time.Millisecond)
				pool, err := NewPool(transport, 100*time.Millisecond, 8)
				if err != nil {
					t.Fatal(err)
				}
				client := NewClient(transport, 100*time.Millisecond)
				result, err := pool.Resolve(t.Context(), "", "a", "example.com", DualStack)
				if err != nil || len(result.Addresses) != 1 || result.NameError || !result.ExpiresAt.After(time.Now()) {
					t.Fatalf("partial pool answer: %+v, %v", result, err)
				}
				if (result.IPv4Error != "") != (failedType == mdns.TypeA) ||
					(result.IPv6Error != "") != (failedType == mdns.TypeAAAA) {
					t.Fatalf("missing family failure: %+v", result)
				}
				legacy, err := client.Resolve(t.Context(), "example.com", DualStack)
				if err != nil || len(legacy.Addresses) != 1 || (legacy.IPv4Error != "") != (result.IPv4Error != "") ||
					(legacy.IPv6Error != "") != (result.IPv6Error != "") {
					t.Fatalf("partial client answer: %+v, %v", legacy, err)
				}
				if pool.cache.Len() != 0 || client.cache.dns.Len() != 0 {
					t.Fatal("partial answer was cached")
				}
				recovered.Store(true)
				result, err = pool.Resolve(t.Context(), "", "a", "example.com", DualStack)
				if err != nil || len(result.Addresses) != 2 || result.IPv4Error != "" || result.IPv6Error != "" {
					t.Fatalf("pool recovery: %+v, %v", result, err)
				}
				legacy, err = client.Resolve(t.Context(), "example.com", DualStack)
				if err != nil || len(legacy.Addresses) != 2 || client.cache.dns.Len() != 1 || pool.cache.Len() != 1 {
					t.Fatalf("client recovery: %+v, %v", legacy, err)
				}
			})
		}
	}
}

func TestDualStackParallelQueriesPreserveOrderAndTTL(t *testing.T) {
	seen, release := make(chan uint16, 2), make(chan struct{})
	address := startResilienceDNS(t, func(request *mdns.Msg, _ bool) *mdns.Msg {
		seen <- request.Question[0].Qtype
		select {
		case <-release:
		case <-t.Context().Done():
			return nil
		}
		return resilienceAnswer(request)
	})
	type outcome struct {
		answer LookupResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		answer, err := NewTransport([]string{address}, time.Second).Lookup(t.Context(), "example.com", DualStack)
		done <- outcome{answer, err}
	}()
	for range 2 {
		select {
		case <-seen:
		case <-time.After(time.Second):
			t.Fatal("one address family blocked the other query")
		}
	}
	close(release)
	result := <-done
	if result.err != nil || len(result.answer.Addresses) != 2 || result.answer.Addresses[0].String() != "192.0.2.7" ||
		result.answer.Addresses[1].String() != "2001:db8::7" || result.answer.TTL != 30*time.Second {
		t.Fatalf("merged answer: %+v, %v", result.answer, result.err)
	}
}

func TestUpstreamTimeoutLeavesBudgetForBackup(t *testing.T) {
	for _, truncate := range []bool{false, true} {
		for _, timeout := range []time.Duration{200 * time.Millisecond, 2 * time.Second} {
			t.Run(timeout.String()+"/tcp="+map[bool]string{false: "false", true: "true"}[truncate], func(t *testing.T) {
				first := startResilienceDNS(t, func(request *mdns.Msg, tcp bool) *mdns.Msg {
					if truncate && !tcp {
						response := new(mdns.Msg)
						response.SetReply(request)
						response.Truncated = true
						return response
					}
					return nil
				})
				var queries atomic.Int32
				backup := startResilienceDNS(t, func(request *mdns.Msg, _ bool) *mdns.Msg {
					queries.Add(1)
					return resilienceAnswer(request)
				})
				pool, err := NewPool(NewTransport([]string{first, backup}, timeout), 200*time.Millisecond, 8)
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					result, err := pool.Resolve(t.Context(), "", "a", "example.com", DualStack)
					if err != nil || len(result.Addresses) != 2 || result.IPv4Error != "" || result.IPv6Error != "" {
						t.Fatalf("backup answer: %+v, %v", result, err)
					}
				}
				if queries.Load() != 2 {
					t.Fatalf("backup queries=%d; expected one query per family, then a cache hit", queries.Load())
				}
			})
		}
	}
}

func TestDualStackWithoutUsableAddressesStillFails(t *testing.T) {
	for _, rcodes := range [][2]int{
		{mdns.RcodeServerFailure, mdns.RcodeServerFailure},
		{mdns.RcodeSuccess, mdns.RcodeServerFailure},
		{mdns.RcodeSuccess, mdns.RcodeNameError},
	} {
		address := startResilienceDNS(t, func(request *mdns.Msg, _ bool) *mdns.Msg {
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Rcode = rcodes[0]
			if request.Question[0].Qtype == mdns.TypeAAAA {
				response.Rcode = rcodes[1]
			}
			return response
		})
		result, err := NewTransport([]string{address}, time.Second).Lookup(t.Context(), "example.com", DualStack)
		if err == nil || len(result.Addresses) != 0 {
			t.Fatalf("A/AAAA response codes %v: expected a lookup error, got %+v, %v", rcodes, result, err)
		}
	}
}

func TestClientCancellationDiscardsPartialAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := NewClient(LookupFunc(func(context.Context, string, Family) (LookupResult, error) {
		cancel()
		return LookupResult{
			Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")},
			TTL:       time.Minute,
			IPv6Error: "AAAA lookup failed",
		}, nil
	}), time.Second)
	if _, err := client.Resolve(ctx, "example.com", DualStack); !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation was ignored: %v", err)
	}
}
