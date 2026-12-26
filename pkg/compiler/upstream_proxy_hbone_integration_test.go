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

package compiler

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/openkruise/agents-api/agents/v1alpha1"
	"golang.org/x/net/http2"
	"google.golang.org/protobuf/types/known/durationpb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
	"github.com/openkruise/agentio/pkg/policy"
)

type h2ProbeStream struct {
	io.Reader
	io.Writer
	close func() error
}

func (c *h2ProbeStream) Close() error                   { return c.close() }
func (*h2ProbeStream) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*h2ProbeStream) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*h2ProbeStream) SetDeadline(time.Time) error      { return nil }
func (*h2ProbeStream) SetReadDeadline(time.Time) error  { return nil }
func (*h2ProbeStream) SetWriteDeadline(time.Time) error { return nil }

// The native fixture maps a.test to this machine's non-loopback IPv4 address.
func TestHostnameConnectServerFirst(t *testing.T) {
	binary, projector := os.Getenv("AGENTIO_TEST_ENVOY_BINARY"), os.Getenv("AGENTIO_TEST_PORTER_PROJECTOR")
	if binary == "" || projector == "" {
		t.Skip("requires native runtime")
	}
	origin, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { discardTestErr(origin.Close()) }()
	port := uint32(origin.Addr().(*net.TCPAddr).Port)
	directory := t.TempDir()
	porterPort, _, _ := nativeLivePorter(t, projector, directory, &securityv1.SecurityProfile{
		Name:      "profile",
		Namespace: "ns",
		Uid:       "profile",
		TcpPolicy: &securityv1.TCPPolicy{},
	})
	ca := nativeCertificate(t, "a.test")
	resources, err := networking.Build(networking.Inputs{
		Gateway: model.Gateway{
			Namespace: "ns",
			Name:      "egress",
			Config: &configv1.EgressGateway{
				EnableHostnameConnect: true,
				TcpPassthrough: []*configv1.TcpPassthroughMatch{{
					Cidrs: []string{"0.0.0.0/0"},
					Ports: []uint32{port},
				}},
				ConnectRateLimit: &configv1.LocalRateLimitSettings{
					Descriptors: []*configv1.RateLimitDescriptor{{
						Entries: []*configv1.RateLimitEntry{
							{
								Key:   "port",
								Value: "origin",
								Cel: fmt.Sprintf(
									`filter_state["envoy.filters.listener.original_dst.local_ip"].port == %d ? "origin" : "other"`,
									port,
								),
							},
						},
						TokenBucket: &configv1.TokenBucket{
							MaxTokens:     2,
							TokensPerFill: 2,
							FillInterval:  durationpb.New(time.Minute),
						},
					}},
				},
			},
		},
		TrustDomain:         "cluster.local",
		UpstreamTrustBundle: ca.pem,
	})
	if err != nil {
		t.Fatal(err)
	}
	edge := nativeHBONECertificates(t)
	address := nativeEnvoyFixture(t, binary, directory, resources, ca, porterPort, edge)
	config := &tls.Config{
		RootCAs:      edge.roots,
		Certificates: []tls.Certificate{edge.client},
		ServerName:   "gateway.test",
		NextProtos:   []string{"h2"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { discardTestErr(conn.Close()) }()
	client, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(host string, want int) io.ReadCloser {
		t.Helper()
		target := fmt.Sprintf("%s:%d", host, port)
		rd, wr := io.Pipe()
		t.Cleanup(func() { discardTestErr(wr.Close()) })
		resp, err := client.RoundTrip((&http.Request{
			Method:        http.MethodConnect,
			URL:           &url.URL{Scheme: "https", Host: target},
			Host:          target,
			Body:          rd,
			ContentLength: -1,
		}).WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			discardTestErr(resp.Body.Close())
			t.Fatalf("CONNECT %s: got %s, want %d", target, resp.Status, want)
		}
		return resp.Body
	}
	discardTestErr(dial("missing.invalid", http.StatusServiceUnavailable).Close())
	for _, host := range []string{"a.test", "a.test."} {
		sent := make(chan error, 1)
		go func() {
			conn, err := origin.Accept()
			if err == nil {
				_, err = io.WriteString(conn, "ready\n")
				discardTestErr(conn.Close())
			}
			sent <- err
		}()
		tunnel := dial(host, http.StatusOK)
		banner, err := bufio.NewReader(tunnel).ReadString('\n')
		discardTestErr(tunnel.Close())
		if err != nil || banner != "ready\n" {
			t.Fatalf("server-first banner=%q err=%v", banner, err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}
	// Literal and resolved destinations must consume the same per-port bucket.
	discardTestErr(dial("192.0.2.1", http.StatusTooManyRequests).Close())
}

func TestUpstreamProxyOnMixedSNIHBONEStreams(t *testing.T) {
	binary, projector := os.Getenv("AGENTIO_TEST_ENVOY_BINARY"), os.Getenv("AGENTIO_TEST_PORTER_PROJECTOR")
	if binary == "" || projector == "" {
		t.Skip("requires native runtime")
	}
	oldSNI := features.EnableSNITrafficPolicy
	features.EnableSNITrafficPolicy = true
	defer func() { features.EnableSNITrafficPolicy = oldSNI }()
	ips, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	ip := ""
	for _, a := range ips {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			ip = p.Addr().String()
			break
		}
	}
	if ip == "" {
		t.Fatal("non-loopback IP required")
	}
	for _, tc := range []struct {
		name     string
		proxyTLS bool
		fqdn     bool
	}{
		{name: "proxy_tls_false"},
		{name: "proxy_tls_true", proxyTLS: true},
		{name: "hostname_connect", fqdn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caA, caB, proxyCA := nativeCertificate(
				t,
				"a.test",
			), nativeCertificate(
				t,
				"b.test",
			), nativeCertificate(
				t,
				"proxy.test",
			)
			var aCalls, bCalls, proxySockets, connects atomic.Int64
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch strings.Split(r.Host, ":")[0] {
				case "a.test":
					aCalls.Add(1)
					if _, err := io.WriteString(w, "A"); err != nil {
						t.Error(err)
					}
				case "b.test":
					bCalls.Add(1)
					if _, err := io.WriteString(w, "B"); err != nil {
						t.Error(err)
					}
				default:
					t.Errorf("unexpected host %s", r.Host)
					w.WriteHeader(400)
				}
			}))
			if err := origin.Listener.Close(); err != nil {
				t.Fatal(err)
			}
			origin.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
			if err != nil {
				t.Fatal(err)
			}
			origin.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if h.ServerName == "a.test" {
					return &caA.cert, nil
				}
				if h.ServerName == "b.test" {
					return &caB.cert, nil
				}
				return nil, fmt.Errorf("unexpected SNI %s", h.ServerName)
			}}
			origin.StartTLS()
			defer origin.Close()
			port := strconv.Itoa(origin.Listener.Addr().(*net.TCPAddr).Port)
			physical := net.JoinHostPort(ip, port)
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				connects.Add(1)
				if r.Method != "CONNECT" || r.Host != "a.test:"+port {
					t.Errorf("proxy received %s %s", r.Method, r.Host)
					w.WriteHeader(400)
					return
				}
				upstream, e := net.Dial("tcp", physical)
				if e != nil {
					t.Error(e)
					w.WriteHeader(502)
					return
				}
				client, buf, e := w.(http.Hijacker).Hijack()
				if e != nil {
					discardTestErr(upstream.Close())
					t.Error(e)
					return
				}
				if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					t.Error(err)
					return
				}
				if err := buf.Flush(); err != nil {
					t.Error(err)
					return
				}
				var wg sync.WaitGroup
				wg.Go(func() {
					_, copyErr := io.Copy(upstream, buf)
					discardTestErr(copyErr)
					discardTestErr(upstream.Close())
				})
				wg.Go(func() {
					_, copyErr := io.Copy(client, upstream)
					discardTestErr(copyErr)
					discardTestErr(client.Close())
				})
				wg.Wait()
			}))
			if err := proxy.Listener.Close(); err != nil {
				t.Fatal(err)
			}
			proxy.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
			if err != nil {
				t.Fatal(err)
			}
			proxy.Config.ConnState = func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					proxySockets.Add(1)
				}
			}
			scheme := "http"
			if tc.proxyTLS {
				scheme = "https"
				proxy.TLS = &tls.Config{Certificates: []tls.Certificate{proxyCA.cert}}
				proxy.StartTLS()
			} else {
				proxy.Start()
			}
			defer proxy.Close()
			endpoint := fmt.Sprintf("%s://proxy.test:%d", scheme, proxy.Listener.Addr().(*net.TCPAddr).Port)
			spec := &api.SecurityProfileSpec{}
			raw := fmt.Sprintf(
				`{"rules":[{"name":"B-direct","match":[{"domains":["b.test"]}],"actions":{"tls":{"action":"Passthrough"}}},{"name":"proxy-fallback","match":[{"domains":["*"]}],"actions":{"tls":{"action":"Passthrough"},"proxy":{"url":%q}}}]}`,
				endpoint,
			)
			if err = json.Unmarshal([]byte(raw), spec); err != nil {
				t.Fatal(err)
			}
			sni, e := policy.CompileSNIRules(spec.Rules)
			if e != nil {
				t.Fatal(e)
			}
			wire, e := securityProfilePayload(
				&securityv1.SecurityProfile{
					Name:      "profile",
					Namespace: "ns",
					Uid:       "profile",
					SniPolicy: sni,
					TcpPolicy: &securityv1.TCPPolicy{},
				},
				spec,
			)
			if e != nil {
				t.Fatal(e)
			}
			directory := t.TempDir()
			porterPort, _, _ := nativeLivePorter(t, projector, directory, wire)
			resources, e := networking.Build(
				networking.Inputs{
					Gateway: model.Gateway{
						Namespace: "ns",
						Name:      "egress",
						Config:    &configv1.EgressGateway{EnableHostnameConnect: tc.fqdn},
					},
					TrustDomain:         "cluster.local",
					UpstreamTrustBundle: caA.pem,
					ProxyTrustBundle:    proxyCA.pem,
				},
			)
			if e != nil {
				t.Fatal(e)
			}
			edge := nativeHBONECertificates(t)
			address := nativeEnvoyFixture(t, binary, directory, resources, caA, porterPort, edge)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			conn, e := tls.DialWithDialer(
				&net.Dialer{Timeout: 3 * time.Second},
				"tcp",
				address,
				&tls.Config{
					RootCAs:      edge.roots,
					Certificates: []tls.Certificate{edge.client},
					ServerName:   "gateway.test",
					NextProtos:   []string{"h2"},
				},
			)
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Log(closeErr)
				}
			}()
			if conn.ConnectionState().NegotiatedProtocol != "h2" {
				t.Fatal("HBONE did not negotiate h2")
			}
			transport := &http2.Transport{}
			h2, e := transport.NewClientConn(conn)
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				if closeErr := h2.Close(); closeErr != nil {
					t.Log(closeErr)
				}
			}()
			// Both independent CONNECT streams must be alive before either ClientHello.
			ready := make(chan struct{}, 2)
			start := make(chan struct{})
			done := make(chan error, 2)
			for _, host := range []string{"a.test", "b.test"} {
				go func(host string) {
					target := physical
					if tc.fqdn {
						target = net.JoinHostPort(host, port)
					}
					rd, wr := io.Pipe()
					req := &http.Request{
						Method:        "CONNECT",
						URL:           &url.URL{Scheme: "https", Host: target},
						Host:          target,
						Header:        make(http.Header),
						Body:          rd,
						ContentLength: -1,
					}
					resp, e := h2.RoundTrip(req.WithContext(ctx))
					if e != nil {
						done <- e
						return
					}
					if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
						discardTestErr(resp.Body.Close())
						done <- fmt.Errorf("outer CONNECT %s %d", resp.Proto, resp.StatusCode)
						return
					}
					stream := &h2ProbeStream{
						Reader: resp.Body,
						Writer: wr,
						close: func() error {
							discardTestErr(wr.Close())
							return resp.Body.Close()
						},
					}
					defer func() { discardTestErr(stream.Close()) }()
					ready <- struct{}{}
					<-start
					roots := caA.roots
					if host == "b.test" {
						roots = caB.roots
					}
					inner := tls.Client(stream, &tls.Config{RootCAs: roots, ServerName: host})
					if e = inner.HandshakeContext(ctx); e != nil {
						done <- fmt.Errorf("%s TLS: %w", host, e)
						return
					}
					if _, e = fmt.Fprintf(
						inner,
						"GET / HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n",
						host,
						port,
					); e != nil {
						done <- e
						return
					}
					r, e := http.ReadResponse(bufio.NewReader(inner), &http.Request{Method: "GET"})
					if e != nil {
						done <- e
						return
					}
					data, e := io.ReadAll(r.Body)
					discardTestErr(r.Body.Close())
					want := "A"
					if host == "b.test" {
						want = "B"
					}
					if e == nil && (r.StatusCode != 200 || string(data) != want) {
						e = fmt.Errorf("%s response %d %q", host, r.StatusCode, data)
					}
					done <- e
				}(host)
			}
			for range 2 {
				select {
				case <-ready:
				case e := <-done:
					close(start)
					t.Fatalf("CONNECT setup: %v", e)
				case <-ctx.Done():
					close(start)
					t.Fatal(ctx.Err())
				}
			}
			if n := h2.State().StreamsActive; n != 2 {
				close(start)
				t.Fatalf("active H2 CONNECT streams=%d", n)
			}
			t.Logf(
				"one physical H2 connection %s -> %s; simultaneous CONNECT streams=2; origin=%s",
				conn.LocalAddr(),
				conn.RemoteAddr(),
				physical,
			)
			close(start)
			for range 2 {
				if e := <-done; e != nil {
					t.Fatal(e)
				}
			}
			if aCalls.Load() != 1 || bCalls.Load() != 1 || proxySockets.Load() != 1 || connects.Load() != 1 {
				t.Fatalf(
					"A=%d B=%d proxySockets=%d CONNECT=%d",
					aCalls.Load(),
					bCalls.Load(),
					proxySockets.Load(),
					connects.Load(),
				)
			}
			t.Logf(
				"A=1 via proxy; B=1 direct; actual proxySockets=1 CONNECT=1 authority=a.test:%s; both original TLS identities verified",
				port,
			)
		})
	}
}
