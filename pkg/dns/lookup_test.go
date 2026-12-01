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
	"net"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestQueryServersRetriesTruncatedResponseOverTCP(t *testing.T) {
	for _, truncateTCP := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete_tcp_answer", true: "truncated_tcp_answer"}[truncateTCP], func(t *testing.T) {
			tcp, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			udp, err := net.ListenPacket("udp", tcp.Addr().String())
			if err != nil {
				if closeErr := tcp.Close(); closeErr != nil {
					t.Errorf("close TCP listener: %v", closeErr)
				}
				t.Fatal(err)
			}
			udpReady, tcpReady := make(chan struct{}), make(chan struct{})
			udpServer := &mdns.Server{
				PacketConn:        udp,
				NotifyStartedFunc: func() { close(udpReady) },
				Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
					m := new(mdns.Msg)
					m.SetReply(r)
					m.Truncated = true
					if err := w.WriteMsg(m); err != nil {
						t.Errorf("write DNS response: %v", err)
					}
				}),
			}
			tcpServer := &mdns.Server{
				Listener:          tcp,
				NotifyStartedFunc: func() { close(tcpReady) },
				Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
					m := new(mdns.Msg)
					m.SetReply(r)
					m.Truncated = truncateTCP
					m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.1")}}
					if err := w.WriteMsg(m); err != nil {
						t.Errorf("write DNS response: %v", err)
					}
				}),
			}
			udpDone, tcpDone := make(chan error, 1), make(chan error, 1)
			go func() { udpDone <- udpServer.ActivateAndServe() }()
			go func() { tcpDone <- tcpServer.ActivateAndServe() }()
			t.Cleanup(func() {
				for _, server := range []*mdns.Server{udpServer, tcpServer} {
					if err := server.Shutdown(); err != nil {
						t.Errorf("shutdown DNS server: %v", err)
					}
				}
				for _, done := range []chan error{udpDone, tcpDone} {
					if err := <-done; err != nil {
						t.Errorf("serve DNS: %v", err)
					}
				}
			})
			for _, ready := range []chan struct{}{udpReady, tcpReady} {
				select {
				case <-ready:
				case <-time.After(time.Second):
					t.Fatal("DNS server did not start")
				}
			}
			transport := NewTransport([]string{tcp.Addr().String()}, time.Second)
			result, err := transport.Lookup(t.Context(), "example.com", IPv4Only)
			if truncateTCP {
				if err == nil {
					t.Fatal("accepted truncated TCP response")
				}
				return
			}
			if err != nil || len(result.Addresses) != 1 || result.Addresses[0].String() != "192.0.2.1" || result.TTL != 30*time.Second {
				t.Fatalf("answer=%+v err=%v", result, err)
			}
		})
	}
}
