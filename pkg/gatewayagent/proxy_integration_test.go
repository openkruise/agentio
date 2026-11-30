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

package gatewayagent

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	service "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/durationpb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/block"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/mcpacl"
	proxyfilter "github.com/openkruise/agentio/extensions/epe/pkg/filters/proxy"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// This runs the real native module, EPE, Unix control/forward sockets and the
// upstream HTTP(S) transport together. The frontend HTTPS codec terminates TLS
// before EPE sees the real URL. No Lua mirror or explicit client proxy is used.
func TestEnvoyUpstreamProxyForwarding(t *testing.T) {
	binary := os.Getenv("AGENTIO_TEST_ENVOY_BINARY")
	library := os.Getenv("AGENTIO_TEST_CONNECTION_POLICY_LIBRARY")
	if binary == "" || library == "" {
		t.Skip("requires the pinned Envoy and Linux connection-policy module")
	}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var proxyIP netip.Addr
	for _, address := range interfaces {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil &&
			prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() {
			proxyIP = prefix.Addr()
			break
		}
	}
	if !proxyIP.IsValid() {
		t.Skip("requires a non-loopback IPv4 test interface for gateway CIDR authorization")
	}
	missingSnapshot := os.Getenv("AGENTIO_TEST_PROXY_SNAPSHOT_MISSING") == "true"
	for _, proxyTLS := range []bool{false, true} {
		for _, targetTLS := range []bool{false, true} {
			t.Run(fmt.Sprintf("proxyTLS=%v/targetTLS=%v", proxyTLS, targetTLS), func(t *testing.T) {
				probe, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				address := probe.Addr().String()
				listenPort := probe.Addr().(*net.TCPAddr).Port
				if err := probe.Close(); err != nil {
					t.Error(err)
				}
				expectedAuthority := fmt.Sprintf("example.com:%d", listenPort)
				checkRequestTrailer := func(r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil || string(body) != "streamed request" ||
						r.Trailer.Get("X-Client-Result") != "received" {
						t.Errorf("request body=%q trailers=%v err=%v", body, r.Trailer, err)
					}
				}
				var calls atomic.Int64
				slowOriginCanceled := make(chan struct{})
				target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.URL.Path == "/slow" {
						select {
						case <-r.Context().Done():
							close(slowOriginCanceled)
						case <-time.After(5 * time.Second):
						}
						return
					}
					if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get(proxyPermitHeader) != "" {
						t.Error("proxy credentials or permit leaked")
					}
					if targetTLS {
						checkRequestTrailer(r)
					}
					w.Header().Set("Trailer", "X-Proxy-Result")
					if _, err := io.WriteString(w, "proxied"); err != nil {
						t.Error(err)
					}
					w.Header().Set("X-Proxy-Result", "complete")
				}))
				if targetTLS {
					target.StartTLS()
				} else {
					target.Start()
				}
				defer target.Close()
				var proxyCalls atomic.Int64
				var tunnelMu sync.Mutex
				var tunnels []net.Conn
				proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					proxyCalls.Add(1)
					if r.Header.Get("Proxy-Authorization") != "" {
						t.Error("proxy auth forwarded")
					}
					if r.Method == "CONNECT" {
						if r.Host != expectedAuthority {
							t.Errorf("CONNECT target: %s", r.Host)
						}
						up, err := net.Dial("tcp", target.Listener.Addr().String())
						if err != nil {
							t.Error(err)
							w.WriteHeader(502)
							return
						}
						defer closeResource(up)
						down, rw, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						defer closeResource(down)
						tunnelMu.Lock()
						tunnels = append(tunnels, down)
						tunnelMu.Unlock()
						if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
							t.Error(err)
							return
						}
						if err := rw.Flush(); err != nil {
							t.Error(err)
							return
						}
						finished := make(chan struct{})
						go func() {
							_, _ = io.Copy(up, rw) //nolint:errcheck // The test closes either end to stop the tunnel.
							close(finished)
						}()
						_, _ = io.Copy(down, up) //nolint:errcheck // The test closes either end to stop the tunnel.
						closeResource(down)
						closeResource(up)
						<-finished
						return
					}
					if r.RequestURI != "http://"+expectedAuthority+"/v1?q=1" {
						t.Errorf("HTTP absolute form: %s", r.RequestURI)
					}
					checkRequestTrailer(r)
					out, err := http.NewRequestWithContext(r.Context(), r.Method, target.URL+r.URL.RequestURI(), nil)
					if err != nil {
						t.Error(err)
						return
					}
					response, err := http.DefaultTransport.RoundTrip(out)
					if err != nil {
						t.Error(err)
						w.WriteHeader(502)
						return
					}
					defer closeResource(response.Body)
					w.Header().Set("Trailer", "X-Proxy-Result")
					if _, err := io.Copy(w, response.Body); err != nil {
						t.Error(err)
					}
					w.Header().Set("X-Proxy-Result", response.Trailer.Get("X-Proxy-Result"))
				}))
				if err := proxy.Listener.Close(); err != nil {
					t.Fatal(err)
				}
				proxy.Listener, err = net.Listen("tcp4", net.JoinHostPort(proxyIP.String(), "0"))
				if err != nil {
					t.Fatal(err)
				}
				proxyScheme := "http"
				if proxyTLS {
					proxy.StartTLS()
					proxyScheme = "https"
				} else {
					proxy.Start()
				}
				defer proxy.Close()
				const proxyHost = "proxy.example.com"
				proxyURL := proxyScheme + "://" + net.JoinHostPort(
					proxyHost,
					strconv.Itoa(proxy.Listener.Addr().(*net.TCPAddr).Port),
				)
				proxyDNS := dns.NewClient(
					dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
						if host != proxyHost {
							return dns.LookupResult{}, fmt.Errorf("unexpected gateway DNS lookup for %s", host)
						}
						return dns.LookupResult{Addresses: []netip.Addr{proxyIP}, TTL: time.Minute}, nil
					}),
					0,
				)
				certificate := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				defer certificate.Close()
				bundle := string(
					pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw}),
				)
				version := upstreamproxy.Version([]byte("accepted-policy"))
				regs, err := filter.Build(block.Definition(), mcpacl.Definition(), proxyfilter.Definition())
				if err != nil {
					t.Fatal(err)
				}
				cfg := proxyfilter.Config{URL: proxyURL, ProfileUID: "profile", PolicyVersion: version}
				mcpDeny, err := regs[1].Parse(json.RawMessage(`{"defaultAction":"deny"}`))
				if err != nil {
					t.Fatal(err)
				}
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				server := grpc.NewServer()
				service.RegisterExternalProcessorServer(server, extproc.NewServer(extproc.ServerDeps{
					Registrations:    regs,
					AuthorizeRequest: egressauthz.NewAggregate(proxyDNS).Authorize,
					Resolve: func(_ context.Context, _ subject.Subject, request *httpreq.HTTPRequest) (engine.Resolution, error) {
						units := []filter.Unit{{Cfgs: []any{nil, nil, cfg}}}
						if request.Path == "/blocked" {
							units = append(units, filter.Unit{Cfgs: []any{block.Config{}, nil, nil}})
						}
						if request.Path == "/tools" {
							units = append(units, filter.Unit{Cfgs: []any{nil, mcpDeny, nil}})
						}
						return engine.Resolution{ProxyManaged: true, Units: units}, nil
					},
				}))
				go func() {
					if err := server.Serve(listener); err != nil {
						t.Error(err)
					}
				}()
				defer server.Stop()
				dir, err := os.MkdirTemp("/tmp", "agentio-proxy-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.RemoveAll(dir); err != nil {
						t.Error(err)
					}
				})
				stop, _, err := startProxyForwarding(Config{Proxy: ProxyConfig{ConfigPath: dir}})
				if err != nil {
					t.Fatal(err)
				}
				defer stop()
				module := map[string]any{
					"name":         "envoy_agentio_connection_policy",
					"do_not_close": true,
					"module":       map[string]any{"local": map[string]any{"filename": library}},
				}
				connection, err := json.Marshal(
					map[string]any{
						"profiles": []any{
							map[string]any{
								"uid":          "profile",
								"proxyManaged": true,
								"proxyOutlets": []any{
									map[string]any{
										"profileUID":    "profile",
										"policyVersion": version,
										"rule":          0,
										"proxyURL":      proxyURL,
									},
								},
							},
						},
					},
				)
				if err != nil {
					t.Fatal(err)
				}
				if missingSnapshot {
					// An older Porter snapshot cannot authorize a newly selected action.
					connection = []byte(`{"profiles":[{"uid":"profile"}]}`)
				}
				state := func(key, value string) any {
					return map[string]any{
						"object_key":    key,
						"factory_key":   "envoy.string",
						"format_string": map[string]any{"text_format_source": map[string]any{"inline_string": value}},
					}
				}
				cluster := func(name string, address map[string]any) any {
					return map[string]any{
						"name":            name,
						"type":            "STATIC",
						"connect_timeout": "1s",
						"load_assignment": map[string]any{
							"cluster_name": name,
							"endpoints": []any{
								map[string]any{
									"lb_endpoints": []any{
										map[string]any{"endpoint": map[string]any{"address": address}},
									},
								},
							},
						},
					}
				}
				epe := cluster("epe", map[string]any{"socket_address": map[string]any{"address": "127.0.0.1", "port_value": listener.Addr().(*net.TCPAddr).Port}}).(map[string]any)
				epe["http2_protocol_options"] = map[string]any{}
				scheme, routeName, port := "http", networking.HTTPForwardProxy, 80
				if targetTLS {
					scheme, routeName, port = "https", networking.TLSConnectOriginate, 443
				}
				routes := generatedProxyTestRoute(t, routeName, bundle, library)
				manager := map[string]any{
					"access_log": []any{
						map[string]any{
							"name": "envoy.access_loggers.stdout",
							"typed_config": map[string]any{
								"@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
								"log_format": map[string]any{
									"text_format_source": map[string]any{
										"inline_string": "%RESPONSE_CODE% %RESPONSE_CODE_DETAILS% %DYNAMIC_METADATA(agentio.proxy)%\n",
									},
								},
							},
						},
					},
					"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
					"stat_prefix": "proxy-test",
					"http_protocol_options": map[string]any{
						"allow_absolute_url": false,
						"enable_trailers":    true,
					},
					"scheme_header_transformation": map[string]any{"scheme_to_overwrite": scheme},
					"route_config":                 routes,
					"http_filters": []any{
						map[string]any{
							"name": "identity",
							"typed_config": map[string]any{
								"@type": "type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config",
								"on_request_headers": []any{
									state("agentio.workload.uid", "workload"),
									state("agentio.workload.name", "pod"),
									state("agentio.workload.namespace", "tenant"),
									state("agentio.proxy.protocol", "agentio.proxy.v1"),
									state("agentio.connection.policy_json", string(connection)),
								},
							},
						},
						map[string]any{
							"name": "store",
							"typed_config": map[string]any{
								"@type":                 "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter",
								"dynamic_module_config": module,
								"filter_name":           "envoy_agentio_connection_policy_store",
							},
						},
						map[string]any{
							"name": "hash",
							"typed_config": map[string]any{
								"@type": "type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config",
								"on_request_headers": []any{
									state(
										"agentio.connection.policy_hash",
										"%DYNAMIC_METADATA(agentio.connection:policy_hash)%",
									),
								},
							},
						},
						map[string]any{
							"name": "envoy.filters.http.ext_proc",
							"typed_config": map[string]any{
								"@type":               "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
								"allow_mode_override": true,
								"grpc_service": map[string]any{
									"envoy_grpc": map[string]any{"cluster_name": "epe"},
								},
								"request_attributes": []string{
									"filter_state['agentio.workload.uid']",
									"filter_state['agentio.workload.name']",
									"filter_state['agentio.workload.namespace']",
									"filter_state['agentio.proxy.protocol']",
									"destination.address",
									"destination.port",
								},
								"metadata_options": map[string]any{
									"receiving_namespaces": map[string]any{"untyped": []string{"agentio.proxy"}},
								},
								"processing_mode": map[string]any{"response_header_mode": "SKIP"},
							},
						},
						map[string]any{
							"name": "agentio.egress_authorization",
							"typed_config": map[string]any{
								"@type":                 "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter",
								"dynamic_module_config": module,
								"filter_name":           "envoy_agentio_egress_authorization",
							},
						},
						map[string]any{
							"name": "envoy.filters.http.router",
							"typed_config": map[string]any{
								"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
							},
						},
					},
				}
				chain := map[string]any{
					"filters": []any{
						map[string]any{
							"name":         "envoy.filters.network.http_connection_manager",
							"typed_config": manager,
						},
					},
				}
				if targetTLS {
					der, err := x509.MarshalPKCS8PrivateKey(certificate.TLS.Certificates[0].PrivateKey)
					if err != nil {
						t.Fatal(err)
					}
					chain["transport_socket"] = map[string]any{
						"name": "envoy.transport_sockets.tls",
						"typed_config": map[string]any{
							"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
							"common_tls_context": map[string]any{
								"tls_certificates": []any{
									map[string]any{
										"certificate_chain": map[string]any{"inline_string": bundle},
										"private_key": map[string]any{
											"inline_string": string(
												pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
											),
										},
									},
								},
							},
						},
					}
				}
				forward := cluster("agentio.proxy.forward", map[string]any{"pipe": map[string]any{"path": filepath.Join(dir, "proxy-forward.sock")}}).(map[string]any)
				const httpOptions = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
				forward["typed_extension_protocol_options"] = map[string]any{
					httpOptions: map[string]any{
						"@type": "type.googleapis.com/" + httpOptions,
						"explicit_http_config": map[string]any{
							"http_protocol_options": map[string]any{"enable_trailers": true},
						},
					},
				}
				config := map[string]any{
					"static_resources": map[string]any{
						"listeners": []any{
							map[string]any{
								"name": "proxy",
								"address": map[string]any{
									"socket_address": map[string]any{"address": "127.0.0.1", "port_value": listenPort},
								},
								"filter_chains": []any{chain},
							},
						},
						"clusters": []any{
							epe,
							cluster(
								"agentio.proxy.control",
								map[string]any{
									"pipe": map[string]any{"path": filepath.Join(dir, "proxy-control.sock")},
								},
							),
							forward,
						},
					},
				}
				data, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "envoy.json")
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				log, err := os.Create(filepath.Join(dir, "envoy.log"))
				if err != nil {
					t.Fatal(err)
				}
				defer closeResource(log)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				cmd := exec.CommandContext(
					ctx,
					binary,
					"-c",
					path,
					"--concurrency",
					"1",
					"--disable-hot-restart",
					"-l",
					"warning",
				)
				cmd.Stdout = log
				cmd.Stderr = log
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() {
					cancel()
					_ = cmd.Wait() //nolint:errcheck // Cancellation intentionally terminates the test Envoy process.
					if t.Failed() {
						b, err := os.ReadFile(filepath.Join(dir, "envoy.log"))
						if err != nil {
							t.Log(err)
						}
						t.Log(string(b))
					}
				}()
				deadline := time.Now().Add(5 * time.Second)
				for {
					c, e := net.DialTimeout("tcp", address, 50*time.Millisecond)
					if e == nil {
						closeResource(c)
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("Envoy did not start")
					}
					time.Sleep(20 * time.Millisecond)
				}
				transport := &http.Transport{
					TLSClientConfig: &tls.Config{
						RootCAs:    certificate.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
						ServerName: "example.com",
					},
				}
				defer transport.CloseIdleConnections()
				request, err := http.NewRequest(
					"POST",
					scheme+"://"+address+"/v1?q=1",
					io.NopCloser(strings.NewReader("streamed request")),
				)
				if err != nil {
					t.Fatal(err)
				}
				request.Host = fmt.Sprintf("EXAMPLE.Com.:%d", port)
				request.Trailer = http.Header{"X-Client-Result": {"received"}}
				request.Header.Set("Proxy-Authorization", "Basic must-not-leak")
				request.Header.Set(proxyPermitHeader, "forged")
				response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(request)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				closeResource(response.Body)
				if missingSnapshot {
					if response.StatusCode != 503 || calls.Load() != 0 || proxyCalls.Load() != 0 {
						t.Fatalf(
							"missing snapshot forwarded: status=%d target=%d proxy=%d",
							response.StatusCode,
							calls.Load(),
							proxyCalls.Load(),
						)
					}
					deadline := time.Now().Add(2 * time.Second)
					for {
						entry, err := os.ReadFile(filepath.Join(dir, "envoy.log"))
						if err != nil {
							t.Fatal(err)
						}
						if strings.Contains(string(entry), "agentio_proxy_policy_missing") {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("503 did not come from the trusted-snapshot guard")
						}
						time.Sleep(20 * time.Millisecond)
					}
					t.Log("missing trusted snapshot rejected before proxy or target connection")
					return
				}
				if response.StatusCode != 200 || strings.TrimSpace(string(body)) != "proxied" || calls.Load() != 1 ||
					proxyCalls.Load() != 1 {
					t.Fatalf(
						"status=%d body=%s target=%d proxy=%d",
						response.StatusCode,
						body,
						calls.Load(),
						proxyCalls.Load(),
					)
				}
				if response.Trailer.Get("X-Proxy-Result") != "complete" {
					t.Fatalf("response trailers=%v", response.Trailer)
				}
				for _, path := range []string{"/blocked", "/tools"} {
					denied, err := http.NewRequest(
						"POST",
						scheme+"://"+address+path,
						strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`),
					)
					if err != nil {
						t.Fatal(err)
					}
					denied.Host = request.Host
					denied.Header.Set("Content-Type", "application/json")
					denied.Header.Set("Mcp-Protocol-Version", "2025-06-18")
					result, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(denied)
					if err != nil {
						t.Fatal(err)
					}
					closeResource(result.Body)
					if result.StatusCode != 403 || proxyCalls.Load() != 1 || calls.Load() != 1 {
						t.Fatalf(
							"later denial %s connected: status=%d target=%d proxy=%d",
							path,
							result.StatusCode,
							calls.Load(),
							proxyCalls.Load(),
						)
					}
				}
				for _, wire := range []string{"GET http://example.com/v1?q=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n"} {
					var conn net.Conn
					conn, err = net.DialTimeout("tcp", address, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
						closeResource(conn)
						t.Fatal(err)
					}
					if targetTLS {
						conn = tls.Client(conn, transport.TLSClientConfig.Clone())
					}
					_, err = io.WriteString(conn, wire)
					if err != nil {
						closeResource(conn)
						t.Fatal(err)
					}
					result, err := http.ReadResponse(bufio.NewReader(conn), nil)
					closeResource(conn)
					if err != nil {
						t.Fatal(err)
					}
					if result.StatusCode < 400 || result.StatusCode >= 500 || proxyCalls.Load() != 1 ||
						calls.Load() != 1 {
						t.Fatalf(
							"explicit client proxy accepted: status=%d target=%d proxy=%d",
							result.StatusCode,
							calls.Load(),
							proxyCalls.Load(),
						)
					}
				}
				if proxyTLS && targetTLS {
					slow, err := http.NewRequestWithContext(t.Context(), "GET", scheme+"://"+address+"/slow", nil)
					if err != nil {
						t.Fatal(err)
					}
					slow.Host = request.Host
					result, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(slow)
					if err != nil {
						t.Fatal(err)
					}
					closeResource(result.Body)
					if result.StatusCode != http.StatusGatewayTimeout {
						t.Fatalf("slow proxied request returned %d, want 504", result.StatusCode)
					}
					select {
					case <-slowOriginCanceled:
					case <-time.After(3 * time.Second):
						t.Fatal("gateway timeout did not cancel the proxied request")
					}
				}
				tunnelMu.Lock()
				for _, tunnel := range tunnels {
					closeResource(tunnel)
				}
				tunnelMu.Unlock()
				proxy.Close()
				callsBeforeFailure := calls.Load()
				failed, err := http.NewRequestWithContext(t.Context(), "GET", request.URL.String(), nil)
				if err != nil {
					t.Fatal(err)
				}
				failed.Host = request.Host
				result, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(failed)
				if err != nil {
					t.Fatal(err)
				}
				closeResource(result.Body)
				if result.StatusCode != 502 || calls.Load() != callsBeforeFailure {
					t.Fatalf("failed proxy did not fail closed: status=%d target=%d", result.StatusCode, calls.Load())
				}
			})
		}
	}
}

func generatedProxyTestRoute(t *testing.T, name, bundle, module string) json.RawMessage {
	t.Helper()
	config := &configv1.EgressGateway{
		Http: &configv1.GatewayHttpSettings{
			Routing: &configv1.HttpRoutingSettings{
				Fallback: &configv1.HttpRouteSettings{Timeout: durationpb.New(time.Second)},
			},
		},
	}
	resources, err := networking.Build(networking.Inputs{
		Gateway:             model.Gateway{Namespace: "tenant", Name: "gateway", Config: config},
		DiscoveryAddress:    "127.0.0.1:15012",
		TrustDomain:         "cluster.local",
		UpstreamTrustBundle: bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range resources {
		if resource.Key.TypeURL != model.RouteType || resource.XDSName != name {
			continue
		}
		route := &routev3.RouteConfiguration{}
		if err := resource.Value.UnmarshalTo(route); err != nil {
			t.Fatal(err)
		}
		data, err := protojson.Marshal(route)
		if err != nil {
			t.Fatal(err)
		}
		path, err := json.Marshal(module)
		if err != nil {
			t.Fatal(err)
		}
		const installedModule = `"/usr/local/lib/libenvoy_agentio_connection_policy.so"`
		return json.RawMessage(strings.ReplaceAll(string(data), installedModule, string(path)))
	}
	t.Fatalf("generated gateway lacks route %s", name)
	return nil
}
