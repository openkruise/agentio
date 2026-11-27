// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package gatewayagent

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestPrivateProxyStreamsAndReportsTruncation(t *testing.T) {
	for _, truncate := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "truncated"}[truncate], func(t *testing.T) {
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			const event = "data: first\n\n"
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				if _, err := io.WriteString(w, event); err != nil {
					t.Error(err)
				}
				w.(http.Flusher).Flush()
				<-release
				if truncate {
					connection, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						closeResource(connection)
					}
				}
			}))
			t.Cleanup(proxy.Close)
			gateway, err := upstreamproxy.NewGateway(nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(gateway.Close)
			version := upstreamproxy.Version([]byte("streaming policy"))
			if err := gateway.Install(
				[]upstreamproxy.RuleOutlet{{ProfileUID: "profile", PolicyVersion: version, ProxyURL: proxy.URL}},
			); err != nil {
				t.Fatal(err)
			}
			forwarder := newProxyForwarder()
			t.Cleanup(forwarder.Close)
			frontend := httptest.NewServer(forwarder)
			t.Cleanup(frontend.Close)
			t.Cleanup(unblock)
			binding := upstreamproxy.Binding{
				WorkloadUID: "workload",
				Scheme:      "http",
				Authority:   "target.invalid:80",
				Method:      "GET",
				Path:        "/events",
			}
			ticket, err := forwarder.commit(
				gateway,
				upstreamproxy.Decision{
					Protocol:      1,
					Binding:       binding,
					ProfileUID:    "profile",
					PolicyVersion: version,
					ProxyURL:      proxy.URL,
					ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
				},
				binding,
				false,
			)
			if err != nil {
				t.Fatal(err)
			}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, frontend.URL+"/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Host = binding.Authority
			request.Header.Set(proxyPermitHeader, ticket)
			response, err := (&http.Client{Timeout: 3 * time.Second}).Do(request)
			if err != nil {
				t.Fatalf("headers were buffered behind the unfinished stream: %v", err)
			}
			defer closeResource(response.Body)
			first := make([]byte, len(event))
			if _, err := io.ReadFull(response.Body, first); err != nil || string(first) != event {
				t.Fatalf("first event was not delivered before stream completion: %q %v", first, err)
			}
			unblock()
			_, err = io.ReadAll(response.Body)
			if (err != nil) != truncate {
				t.Fatalf("truncated=%t, downstream read error=%v", truncate, err)
			}
		})
	}
}

func TestPrivateProxyForwarderRequiresCommittedPermit(t *testing.T) {
	var calls atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get(proxyPermitHeader) != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("internal authorization leaked")
		}
		if r.RequestURI != "http://target.invalid:80/v1?q=1" {
			t.Errorf("incorrect target: %s", r.RequestURI)
		}
		w.Header().Set("X-Origin", "kept")
		if _, err := io.WriteString(w, "private gateway"); err != nil {
			t.Error(err)
		}
	}))
	defer proxy.Close()
	gateway, err := upstreamproxy.NewGateway(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	version := upstreamproxy.Version([]byte("policy"))
	if err := gateway.Install(
		[]upstreamproxy.RuleOutlet{{ProfileUID: "profile", PolicyVersion: version, ProxyURL: proxy.URL}},
	); err != nil {
		t.Fatal(err)
	}
	f := newProxyForwarder()
	defer f.Close()
	dir, err := os.MkdirTemp("/tmp", "agentio-proxy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	listener, err := listenSocket(filepath.Join(dir, "forward.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: f}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	defer closeResource(server)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", listener.Addr().String())
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	request := func(ticket string) *http.Response {
		t.Helper()
		req, err := http.NewRequest("GET", "http://target.invalid/v1?q=1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if ticket != "" {
			req.Header.Set(proxyPermitHeader, ticket)
		}
		req.Header.Set("Proxy-Authorization", "Basic never-forward")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, ticket := range []string{"", "forged-app-header"} {
		resp := request(ticket)
		closeResource(resp.Body)
		if resp.StatusCode != 403 {
			t.Fatalf("uncommitted request accepted: %d", resp.StatusCode)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid request contacted proxy")
	}
	binding := upstreamproxy.Binding{
		WorkloadUID: "workload",
		Scheme:      "http",
		Authority:   "target.invalid:80",
		Method:      "GET",
		Path:        "/v1?q=1",
	}
	decision := upstreamproxy.Decision{
		Protocol:      1,
		Binding:       binding,
		ProfileUID:    "profile",
		PolicyVersion: version,
		ProxyURL:      proxy.URL,
		ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
	}
	ticket, err := f.commit(gateway, decision, binding, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("commit connected before request")
	}
	resp := request(ticket)
	body, err := io.ReadAll(resp.Body)
	closeResource(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(body) != "private gateway" ||
		resp.Header.Get("X-Origin") != "kept" {
		t.Fatalf("forwarding failed: %d %q %v", resp.StatusCode, body, err)
	}
	resp = request(ticket)
	closeResource(resp.Body)
	if resp.StatusCode != 403 || calls.Load() != 1 {
		t.Fatal("replay reached proxy")
	}
	for name := range resp.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-agentio-proxy-") {
			t.Fatal("internal header exposed")
		}
	}
}

func TestPrivateProxyForwarderChecksCanonicalAuthority(t *testing.T) {
	version := upstreamproxy.Version([]byte("authority policy"))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Observed-Host", r.Host)
	}))
	t.Cleanup(proxy.Close)
	gateway, err := upstreamproxy.NewGateway(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	if err := gateway.Install(
		[]upstreamproxy.RuleOutlet{{ProfileUID: "profile", PolicyVersion: version, ProxyURL: proxy.URL}},
	); err != nil {
		t.Fatal(err)
	}
	f := newProxyForwarder()
	t.Cleanup(f.Close)
	for _, test := range []struct {
		wire  string
		bound string
		want  int
	}{
		{"TARGET.Invalid.", "target.invalid:80", 200},
		{"TARGET.Invalid.:08443", "target.invalid:8443", 200},
		{"[2001:0DB8:0:0:0:0:0:1]:8443", "[2001:db8::1]:8443", 200},
		{"[::ffff:192.0.2.1]", "192.0.2.1:80", 200},
		{"[2001:db8::2]:8443", "[2001:db8::1]:8443", 403},
		{"target.invalid:9443", "target.invalid:8443", 403},
		{"another.invalid:8443", "target.invalid:8443", 403},
		{"target.invalid:8443/path", "target.invalid:8443", 403},
	} {
		t.Run(test.wire, func(t *testing.T) {
			binding := upstreamproxy.Binding{
				WorkloadUID: "workload",
				Scheme:      "http",
				Authority:   test.bound,
				Method:      "GET",
				Path:        "/",
			}
			ticket, err := f.commit(
				gateway,
				upstreamproxy.Decision{
					Protocol:      1,
					Binding:       binding,
					ProfileUID:    "profile",
					PolicyVersion: version,
					ProxyURL:      proxy.URL,
					ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
				},
				binding,
				false,
			)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Host = test.wire
			request.Header.Set(proxyPermitHeader, ticket)
			response := httptest.NewRecorder()
			f.ServeHTTP(response, request)
			if response.Code != test.want ||
				test.want == 200 && response.Header().Get("X-Observed-Host") != test.bound {
				t.Fatalf("status=%d upstream host=%q", response.Code, response.Header().Get("X-Observed-Host"))
			}
		})
	}
}

func TestPrivateProxyForwarderPreservesAllowedTrailers(t *testing.T) {
	const (
		allowed = "X-Result"
		late    = "X-Late"
		hop     = "X-Hop"
		private = "X-Agentio-Proxy-Internal"
	)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "request body" {
			t.Errorf("request body=%q err=%v", body, err)
		}
		if r.Trailer.Get(allowed) != "request trailer" || r.Trailer.Get(hop) != "" || r.Trailer.Get(private) != "" {
			t.Errorf("request trailers=%v", r.Trailer)
		}
		w.Header().Set("Connection", hop)
		w.Header().Set("Trailer", strings.Join([]string{allowed, hop, private}, ", "))
		if _, err := io.WriteString(w, "response body"); err != nil {
			t.Error(err)
		}
		w.Header().Set(allowed, "response trailer")
		w.Header().Set(http.TrailerPrefix+late, "unannounced trailer")
		w.Header().Set(http.TrailerPrefix+"Content-Type", "forbidden trailer")
		w.Header().Set(hop, "hop trailer")
		w.Header().Set(private, "private trailer")
	}))
	t.Cleanup(proxy.Close)
	gateway, err := upstreamproxy.NewGateway(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	version := upstreamproxy.Version([]byte("trailer policy"))
	if err := gateway.Install(
		[]upstreamproxy.RuleOutlet{{ProfileUID: "profile", PolicyVersion: version, ProxyURL: proxy.URL}},
	); err != nil {
		t.Fatal(err)
	}
	forwarder := newProxyForwarder()
	t.Cleanup(forwarder.Close)
	frontend := httptest.NewServer(forwarder)
	t.Cleanup(frontend.Close)
	binding := upstreamproxy.Binding{
		WorkloadUID: "workload",
		Scheme:      "http",
		Authority:   "target.invalid:80",
		Method:      "POST",
		Path:        "/",
	}
	ticket, err := forwarder.commit(
		gateway,
		upstreamproxy.Decision{
			Protocol:      1,
			Binding:       binding,
			ProfileUID:    "profile",
			PolicyVersion: version,
			ProxyURL:      proxy.URL,
			ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
		},
		binding,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		frontend.URL,
		io.NopCloser(strings.NewReader("request body")),
	)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = binding.Authority
	request.Header.Set(proxyPermitHeader, ticket)
	request.Header.Set("Connection", hop)
	request.Trailer = http.Header{allowed: {"request trailer"}, hop: {"hop trailer"}, private: {"private trailer"}}
	response, err := frontend.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer closeResource(response.Body)
	if _, ok := response.Trailer[allowed]; !ok || len(response.Trailer) != 1 {
		t.Fatalf("response trailer declaration=%v", response.Trailer)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || string(body) != "response body" {
		t.Fatalf("status=%d body=%q err=%v", response.StatusCode, body, err)
	}
	if len(response.Trailer) != 2 || response.Trailer.Get(allowed) != "response trailer" ||
		response.Trailer.Get(late) != "unannounced trailer" {
		t.Fatalf("response trailers=%v", response.Trailer)
	}
}
