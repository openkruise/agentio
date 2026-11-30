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
package networking

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	extprocservice "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/mcpacl"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

// This tests Envoy's BUFFERED ext_proc ordering with the real EPE and native gate.
func TestEnvoyProxyGateWaitsForBody(t *testing.T) {
	binary := os.Getenv("AGENTIO_TEST_ENVOY_BINARY")
	library := os.Getenv("AGENTIO_TEST_CONNECTION_POLICY_LIBRARY")
	if binary == "" || library == "" {
		t.Skip("requires the pinned Envoy and Linux connection-policy module")
	}
	for _, action := range []string{"allow", "deny", "unavailable"} {
		t.Run(action, func(t *testing.T) {
			var originCalls, originConnections atomic.Int64
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originCalls.Add(1)
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				if _, err := io.WriteString(w, "origin"); err != nil {
					t.Error(err)
				}
			}))
			origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					originConnections.Add(1)
				}
			}
			origin.Start()
			defer origin.Close()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			if action == "unavailable" {
				if err := listener.Close(); err != nil {
					t.Error(err)
				}
			} else {
				regs, err := filter.Build(mcpacl.Definition())
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := regs[0].Parse(json.RawMessage(`{"defaultAction":"` + action + `"}`))
				if err != nil {
					t.Fatal(err)
				}
				epe := extproc.NewServer(extproc.ServerDeps{
					Registrations: regs,
					Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
						return engine.Resolution{ProxyManaged: true, Units: []filter.Unit{{Cfgs: []any{cfg}}}}, nil
					},
				})
				server := grpc.NewServer()
				defer server.Stop()
				extprocservice.RegisterExternalProcessorServer(server, epe)
				go func() {
					if err := server.Serve(listener); err != nil {
						t.Error(err)
					}
				}()
			}
			identity := []any{}
			for key, value := range map[string]string{"agentio.workload.namespace": "ns", "agentio.workload.name": "pod"} {
				identity = append(
					identity,
					map[string]any{
						"object_key":    key,
						"factory_key":   "envoy.string",
						"format_string": map[string]any{"text_format_source": map[string]any{"inline_string": value}},
						"read_only":     true,
					},
				)
			}
			manager := map[string]any{
				"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
				"stat_prefix": "proxy-gate",
				"route_config": map[string]any{
					"name": "gate",
					"virtual_hosts": []any{
						map[string]any{
							"name":    "gate",
							"domains": []string{"*"},
							"routes": []any{
								map[string]any{
									"match": map[string]any{"prefix": "/"},
									"route": map[string]any{"cluster": "origin"},
								},
							},
						},
					},
				},
				"http_filters": []any{
					map[string]any{
						"name": "envoy.filters.http.set_filter_state",
						"typed_config": map[string]any{
							"@type":              "type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config",
							"on_request_headers": identity,
						},
					},
					map[string]any{
						"name": "envoy.filters.http.ext_proc",
						"typed_config": map[string]any{
							"@type":               "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
							"grpc_service":        map[string]any{"envoy_grpc": map[string]any{"cluster_name": "epe"}},
							"failure_mode_allow":  true,
							"allow_mode_override": true,
							"message_timeout":     "2s",
							"request_attributes": []string{
								"filter_state['agentio.workload.namespace']",
								"filter_state['agentio.workload.name']",
							},
							"metadata_options": map[string]any{
								"receiving_namespaces": map[string]any{"untyped": []string{"agentio.proxy"}},
							},
							"processing_mode": map[string]any{
								"request_header_mode":  "SEND",
								"response_header_mode": "SKIP",
								"request_body_mode":    "NONE",
								"response_body_mode":   "NONE",
							},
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
			module := map[string]any{
				"name":         "envoy_agentio_connection_policy",
				"do_not_close": true,
				"module":       map[string]any{"local": map[string]any{"filename": library}},
			}
			filters := manager["http_filters"].([]any)
			identityConfig := filters[0].(map[string]any)["typed_config"].(map[string]any)
			identityConfig["on_request_headers"] = append(
				identityConfig["on_request_headers"].([]any),
				map[string]any{
					"object_key":  "agentio.connection.policy_json",
					"factory_key": "envoy.string",
					"format_string": map[string]any{
						"text_format_source": map[string]any{
							"inline_string": `{"profiles":[{"uid":"proxy","proxyManaged":true}]}`,
						},
					},
				},
			)
			store := map[string]any{
				"name": "agentio.connection_policy_store",
				"typed_config": map[string]any{
					"@type":                 "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter",
					"dynamic_module_config": module,
					"filter_name":           "envoy_agentio_connection_policy_store",
				},
			}
			hash := map[string]any{
				"name": "agentio.connection_hash",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config",
					"on_request_headers": []any{
						map[string]any{
							"object_key":  "agentio.connection.policy_hash",
							"factory_key": "envoy.string",
							"format_string": map[string]any{
								"text_format_source": map[string]any{
									"inline_string": "%DYNAMIC_METADATA(agentio.connection:policy_hash)%",
								},
							},
						},
					},
				},
			}
			gate := map[string]any{
				"name": "agentio.egress_authorization",
				"typed_config": map[string]any{
					"@type":                 "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter",
					"dynamic_module_config": module,
					"filter_name":           "envoy_agentio_egress_authorization",
				},
			}
			manager["route_config"].(map[string]any)["typed_per_filter_config"] = map[string]any{
				"agentio.egress_authorization": map[string]any{
					"@type":                 "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute",
					"dynamic_module_config": module,
					"filter_name":           "envoy_agentio_egress_authorization",
					"filter_config": map[string]any{
						"@type": "type.googleapis.com/google.protobuf.Struct",
						"value": map[string]any{"mode": "DYNAMIC_FORWARD", "default_port": 80},
					},
				},
			}
			manager["http_filters"] = []any{filters[0], store, hash, filters[1], gate, filters[2]}
			cluster := func(name string, port int) map[string]any {
				return map[string]any{
					"name":            name,
					"type":            "STATIC",
					"connect_timeout": "1s",
					"load_assignment": map[string]any{
						"cluster_name": name,
						"endpoints": []any{
							map[string]any{
								"lb_endpoints": []any{
									map[string]any{
										"endpoint": map[string]any{
											"address": map[string]any{
												"socket_address": map[string]any{
													"address":    "127.0.0.1",
													"port_value": port,
												},
											},
										},
									},
								},
							},
						},
					},
				}
			}
			epeCluster := cluster("epe", listener.Addr().(*net.TCPAddr).Port)
			epeCluster["http2_protocol_options"] = map[string]any{}
			config := map[string]any{
				"admin": map[string]any{
					"address": map[string]any{
						"socket_address": map[string]any{"address": "127.0.0.1", "port_value": 0},
					},
				},
				"static_resources": map[string]any{
					"listeners": []any{
						map[string]any{
							"name": "gate",
							"address": map[string]any{
								"socket_address": map[string]any{"address": "127.0.0.1", "port_value": 0},
							},
							"filter_chains": []any{
								map[string]any{
									"filters": []any{
										map[string]any{
											"name":         "envoy.filters.network.http_connection_manager",
											"typed_config": manager,
										},
									},
								},
							},
						},
					},
					"clusters": []any{epeCluster, cluster("origin", origin.Listener.Addr().(*net.TCPAddr).Port)},
				},
			}
			data, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			address, _ := runCompatibilityEnvoy(t, binary, string(data))
			req, err := http.NewRequest(
				"POST",
				"http://"+address+"/tools",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`),
			)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
			req.Header.Set("agentio.proxy.checked", "true")
			response, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if err := response.Body.Close(); err != nil {
				t.Error(err)
			}
			want := 200
			if action == "deny" {
				want = 403
			} else if action == "unavailable" {
				want = 503
			}
			if response.StatusCode != want {
				t.Fatalf("status=%d want=%d body=%s", response.StatusCode, want, body)
			}
			if (originCalls.Load() == 1) != (action == "allow") {
				t.Fatalf("origin calls=%d for %s", originCalls.Load(), action)
			}
			if action != "allow" && originConnections.Load() != 0 {
				t.Fatalf("origin connection established before verdict: %d", originConnections.Load())
			}
		})
	}
}
