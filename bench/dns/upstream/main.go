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

// Command dns-upstream supplies deterministic DNS answers and query counters.
package main

import (
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/openkruise/agentio/pkg/log"
)

var upstreamLog = log.New("dns-upstream")

func main() {
	if err := run(); err != nil {
		upstreamLog.Error("DNS benchmark upstream failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":5353", "UDP/TCP DNS listen address")
	stats := flag.String("stats", ":8080", "HTTP query counter endpoint")
	ttl := flag.Uint("ttl", 300, "answer TTL in seconds; zero disables caching")
	delay := flag.Duration("delay", 0, "simulated upstream latency")
	flag.Parse()
	var queries atomic.Uint64
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, request *mdns.Msg) {
		queries.Add(1)
		time.Sleep(*delay)
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		for _, question := range request.Question {
			header := mdns.RR_Header{
				Name:   question.Name,
				Rrtype: question.Qtype,
				Class:  mdns.ClassINET,
				Ttl:    uint32(*ttl),
			}
			switch question.Qtype {
			case mdns.TypeA:
				response.Answer = append(response.Answer, &mdns.A{Hdr: header, A: net.ParseIP("192.0.2.7")})
			case mdns.TypeAAAA:
				response.Answer = append(response.Answer, &mdns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::7")})
			}
		}
		if err := w.WriteMsg(response); err != nil {
			upstreamLog.Error("write DNS response", "error", err)
		}
	})
	errors := make(chan error, 3)
	for _, protocol := range []string{"udp", "tcp"} {
		server := &mdns.Server{Addr: *listen, Net: protocol, Handler: handler}
		go func() { errors <- server.ListenAndServe() }()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(map[string]uint64{"queries": queries.Load()}); err != nil {
			upstreamLog.Error("write DNS query stats", "error", err)
		}
	})
	server := &http.Server{Addr: *stats, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { errors <- server.ListenAndServe() }()
	return <-errors
}
