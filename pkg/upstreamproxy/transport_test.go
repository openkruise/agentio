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
package upstreamproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func closeProxyTestResource(t *testing.T, resource io.Closer) {
	t.Helper()
	if err := resource.Close(); err != nil {
		t.Error(err)
	}
}

func TestParse(t *testing.T) {
	for _, raw := range []string{"direct", "default", "http://p", "http://p:0", "http://p:65536", "http://u:p@p:80", "http://p:80/x", "http://p:80?", "http://p:80?q=x", "http://p:80#", "http://p:80#x", "socks5://p:1080", "SOCKS5://p:1080", "socks5h://p:80", "http://[fe80::1%25en0]:80", "http://p:80/%2f"} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"http://PROXY.Example.:80/", "https://127.0.0.1:443", "https://[::1]:443"} {
		if _, err := Parse(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	u, err := Parse("http://PROXY.Example.:80/")
	if err != nil || u.String() != "http://proxy.example:80" {
		t.Fatalf("normalization: %v %v", u, err)
	}
}

func TestParseErrorOmitsProxyCredentials(t *testing.T) {
	for name, raw := range map[string]string{
		"invalid port":   "http://proxy-user:proxy-password@proxy.example:bad",
		"invalid escape": "http://proxy-user:proxy-password@proxy.example:80/%zz",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(raw)
			if err == nil || err.Error() != "invalid proxy URL" {
				t.Fatal("expected a sanitized proxy URL parse error")
			}
		})
	}
}

// The proxy resolves example.com by mapping it to a local target. The client
// dial hook below refuses every address except the proxy, proving target DNS
// and target sockets are not used by the gateway transport.
func TestHTTPAndHTTPSProxyMatrix(t *testing.T) {
	for _, proxyTLS := range []bool{false, true} {
		for _, targetTLS := range []bool{false, true} {
			t.Run(fmt.Sprintf("proxyTLS=%v/targetTLS=%v", proxyTLS, targetTLS), func(t *testing.T) {
				target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Proxy-Authorization") != "" {
						t.Error("proxy credential leaked to target")
					}
					if _, err := fmt.Fprint(w, "target reached"); err != nil {
						t.Error(err)
					}
				}))
				if !targetTLS {
					target.Close()
					target = httptest.NewServer(
						http.HandlerFunc(
							func(w http.ResponseWriter, r *http.Request) {
								if _, err := fmt.Fprint(w, "target reached"); err != nil {
									t.Error(err)
								}
							},
						),
					)
				}
				defer target.Close()
				seen := make(chan string, 4)
				p := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Proxy-Authorization") != "" {
						t.Error("client proxy credential forwarded")
					}
					seen <- r.Method + " " + r.RequestURI
					if r.Method == "CONNECT" {
						up, err := net.Dial("tcp", target.Listener.Addr().String())
						if err != nil {
							t.Error(err)
							w.WriteHeader(502)
							return
						}
						defer up.Close() //nolint:errcheck // Either end may have already closed the test tunnel.
						down, rw, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						defer down.Close() //nolint:errcheck // Either end may have already closed the test tunnel.
						if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
							t.Error(err)
							return
						}
						if err := rw.Flush(); err != nil {
							t.Error(err)
							return
						}
						go func() {
							_, _ = io.Copy(up, rw) //nolint:errcheck // The test closes either end to stop the tunnel.
						}()
						_, _ = io.Copy(down, up) //nolint:errcheck // The test closes either end to stop the tunnel.
						return
					}
					if !r.URL.IsAbs() {
						t.Error("HTTP target requires absolute-form")
					}
					out := r.Clone(r.Context())
					out.URL.Scheme = "http"
					out.URL.Host = target.Listener.Addr().String()
					out.RequestURI = ""
					resp, err := http.DefaultTransport.RoundTrip(out)
					if err != nil {
						t.Error(err)
						w.WriteHeader(502)
						return
					}
					defer resp.Body.Close() //nolint:errcheck // The test already checks the response copied to the client.
					if _, err := io.Copy(w, resp.Body); err != nil {
						t.Error(err)
					}
				}))
				if proxyTLS {
					p.StartTLS()
				} else {
					p.Start()
				}
				defer p.Close()
				roots := x509.NewCertPool()
				if proxyTLS {
					roots.AddCert(p.Certificate())
				}
				if targetTLS {
					roots.AddCert(target.Certificate())
				}
				tr, err := newTestTransport(p.URL, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
				if err != nil {
					t.Fatal(err)
				}
				defer tr.CloseIdleConnections()
				restrictDial(tr, p.Listener.Addr().String())
				scheme := "http"
				if targetTLS {
					scheme = "https"
				}
				req, err := http.NewRequest("GET", scheme+"://example.com:8443/v1?q=1", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Proxy-Authorization", "Basic must-not-escape")
				resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer closeProxyTestResource(t, resp.Body)
				body, err := io.ReadAll(resp.Body)
				if err != nil || string(body) != "target reached" {
					t.Fatalf("body=%q err=%v", body, err)
				}
				want := "GET http://example.com:8443/v1?q=1"
				if targetTLS {
					want = "CONNECT example.com:8443"
				}
				if got := <-seen; got != want {
					t.Fatalf("wire request %q, want %q", got, want)
				}
				if req.Header.Get("Proxy-Authorization") == "" {
					t.Fatal("caller request mutated")
				}
				if targetTLS {
					bad, err := http.NewRequest("GET", "https://wrong.invalid:8443/v1", nil)
					if err != nil {
						t.Fatal(err)
					}
					response, err := tr.RoundTrip(bad)
					if err == nil {
						closeProxyTestResource(t, response.Body)
						t.Fatal("target TLS hostname verification skipped")
					}
					if !strings.Contains(err.Error(), "certificate") {
						t.Fatalf("unexpected target TLS failure: %v", err)
					}
				}
			})
		}
	}
}

func restrictDial(tr *Transport, proxy string) {
	dial := tr.transport.DialContext
	tr.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != proxy {
			return nil, fmt.Errorf("forbidden target dial/DNS: %s", address)
		}
		return dial(ctx, network, address)
	}
}

func newTestTransport(raw string, trust *tls.Config) (*Transport, error) {
	endpoint, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return newTransport(endpoint, trust, netip.MustParseAddrPort(endpoint.Host))
}

func TestProxyFailureNeverFallsBack(t *testing.T) {
	for _, code := range []int{407, 502} {
		p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		tr, err := newTestTransport(p.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		restrictDial(tr, p.Listener.Addr().String())
		var directAttempts atomic.Int64
		proxyDial := tr.transport.DialContext
		tr.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != p.Listener.Addr().String() {
				directAttempts.Add(1)
			}
			return proxyDial(ctx, network, address)
		}
		req, err := http.NewRequest("GET", "https://example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := tr.RoundTrip(req); err == nil {
			closeProxyTestResource(t, resp.Body)
			t.Errorf("CONNECT %d accepted", code)
		}
		if directAttempts.Load() != 0 {
			t.Fatal("proxy failure attempted a direct connection")
		}
		tr.CloseIdleConnections()
		p.Close()
	}
	if _, err := newTestTransport("https://127.0.0.1:443", &tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Fatal("insecure TLS accepted")
	}
	tr, err := newTestTransport("http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("cancellation=%v", err)
	}
}

func TestProxyTLSVerification(t *testing.T) {
	if _, err := newTestTransport(
		"https://127.0.0.1:443",
		&tls.Config{Certificates: []tls.Certificate{{}}},
	); err == nil {
		t.Fatal("proxy client certificate configuration accepted")
	}
	if _, err := NewGateway(
		&tls.Config{
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil },
		},
	); err == nil {
		t.Fatal("proxy client certificate callback accepted")
	}
	p := httptest.NewTLSServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted proxy accepted") }),
	)
	defer p.Close()
	tr, err := newTestTransport(p.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := tr.RoundTrip(req); err == nil {
		closeProxyTestResource(t, resp.Body)
		t.Fatal("untrusted proxy TLS accepted")
	}
}

func TestHTTPProxyRejectsAuthenticationChallenge(t *testing.T) {
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer p.Close()
	tr, err := newTestTransport(p.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequest("GET", "http://target.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		closeProxyTestResource(t, resp.Body)
	}
	if err == nil || !strings.Contains(err.Error(), "proxy authentication is unsupported") {
		t.Fatalf("proxy authentication challenge returned %v", err)
	}
}

func TestUnsupportedProxyScheme(t *testing.T) {
	for _, raw := range []string{"socks5://127.0.0.1:1080", "SOCKS5://proxy.example:1080", "socks5h://proxy.example:1080"} {
		t.Run(raw, func(t *testing.T) {
			gateway, err := NewGateway(nil)
			if err != nil {
				t.Fatal(err)
			}
			err = gateway.Install(
				[]RuleOutlet{{ProfileUID: "profile", PolicyVersion: Version([]byte("policy")), Rule: 0, ProxyURL: raw}},
			)
			if err == nil || !strings.Contains(err.Error(), "only http and https are supported") {
				t.Fatalf("trusted snapshot accepted unsupported endpoint: %v", err)
			}
		})
	}
}
