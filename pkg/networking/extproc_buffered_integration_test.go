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

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extprocservice "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/mcpacl"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/model"
)

// This tests Envoy's BUFFERED ext_proc ordering with the real EPE and the Envoy policy filter.
func TestEnvoyBufferedEPEForwarding(t *testing.T) {
	binary := os.Getenv("AGENTIO_TEST_ENVOY_BINARY")
	library := os.Getenv("AGENTIO_TEST_CONNECTION_POLICY_LIBRARY")
	if binary == "" || library == "" {
		t.Skip("requires the pinned Envoy and Linux connection-policy module")
	}
	for _, tc := range []struct {
		name             string
		policy           string
		failureModeAllow bool
		want             int
	}{
		{"allow", "allow", false, http.StatusOK},
		{"deny", "deny", false, http.StatusForbidden},
		{"unavailable_fail_closed", "", false, http.StatusServiceUnavailable},
		{"unavailable_fail_open", "", true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			if tc.policy == "" {
				if err := listener.Close(); err != nil {
					t.Error(err)
				}
			} else {
				regs, err := filter.Build(mcpacl.Definition())
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := regs[0].Parse(json.RawMessage(`{"defaultAction":"` + tc.policy + `"}`))
				if err != nil {
					t.Fatal(err)
				}
				epe := extproc.NewServer(extproc.ServerDeps{
					Registrations: regs,
					Resolve: func(_ context.Context, _ subject.Subject, req *httpreq.HTTPRequest) (engine.Resolution, error) {
						if req.Path == "/upload" {
							return engine.Resolution{}, nil
						}
						return engine.Resolution{Units: []filter.Unit{{Cfgs: []any{cfg}}}}, nil
					},
				})
				server := grpc.NewServer(grpc.MaxRecvMsgSize(model.MaxHTTPCalloutBodyBytes + (64 << 10)))
				defer server.Stop()
				extprocservice.RegisterExternalProcessorServer(server, epe)
				go func() {
					if err := server.Serve(listener); err != nil {
						t.Error(err)
					}
				}()
			}
			identity := []any{}
			for key, value := range map[string]string{"agentio.workload.namespace": "ns", "agentio.workload.name": "pod", "agentio.workload.uid": "workload"} {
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
			host := &routev3.VirtualHost{
				Name: "gate", Domains: []string{"*"}, Routes: []*routev3.Route{forwardRoute("origin", nil)},
			}
			setInspectionBufferLimits(host)
			hostJSON, err := protojson.Marshal(host)
			if err != nil {
				t.Fatal(err)
			}
			retryJSON, err := protojson.Marshal((&resourceBuilder{}).retryBufferFilter())
			if err != nil {
				t.Fatal(err)
			}
			manager := map[string]any{
				"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
				"stat_prefix": "buffered-epe",
				"route_config": map[string]any{
					"name":          "gate",
					"virtual_hosts": []any{json.RawMessage(hostJSON)},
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
							"failure_mode_allow":  tc.failureModeAllow,
							"status_on_error":     map[string]any{"code": 503},
							"allow_mode_override": true,
							"message_timeout":     "2s",
							"request_attributes": []string{
								"filter_state['agentio.workload.namespace']",
								"filter_state['agentio.workload.name']",
								"filter_state['agentio.workload.uid']",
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
						"value": map[string]any{
							"mode":         "DYNAMIC_FORWARD",
							"default_port": 80,
						},
					},
				},
			}
			manager["http_filters"] = []any{filters[0], json.RawMessage(retryJSON), filters[1], gate, filters[2]}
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
				"bootstrap_extensions": []any{map[string]any{
					"name": "envoy.bootstrap.dynamic_modules",
					"typed_config": map[string]any{
						"@type":                 "type.googleapis.com/envoy.extensions.bootstrap.dynamic_modules.v3.DynamicModuleBootstrapExtension",
						"dynamic_module_config": module,
						"extension_name":        "agentio.dns_lifecycle",
					},
				}},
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
			address, admin := runCompatibilityEnvoy(t, binary, string(data))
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
			if response.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d body=%s", response.StatusCode, tc.want, body)
			}
			forwarded := tc.want == http.StatusOK
			if (originCalls.Load() == 1) != forwarded {
				t.Fatalf("origin calls=%d for %s", originCalls.Load(), tc.name)
			}
			if !forwarded && originConnections.Load() != 0 {
				t.Fatalf("origin connection established before verdict: %d", originConnections.Load())
			}
			if tc.name == "allow" {
				checkEnvoyUploadLimits(t, address, admin)
				if got := originCalls.Load(); got != 4 {
					t.Fatalf("origin received %d requests, want only the four allowed uploads", got)
				}
			}
		})
	}
}

func checkEnvoyUploadLimits(t *testing.T, address, admin string) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	post := func(path, body string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"http://"+address+path,
			strings.NewReader(body),
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s with %d bytes returned %d, want %d", path, len(body), resp.StatusCode, want)
		}
	}
	// Both uninspected requests must reach the origin. Only the larger one
	// should exhaust the router's retry budget.
	upload := strings.Repeat("a", 1<<20)
	post("/upload", upload, http.StatusOK)
	post("/upload", upload+"a", http.StatusOK)
	stats, err := client.Get("http://" + admin + "/stats?filter=retry_or_shadow_abandoned")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stats.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := stats.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "cluster.origin.retry_or_shadow_abandoned: 1\n") {
		t.Fatalf("expected exactly one abandoned retry buffer: %s", data)
	}
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`
	inspected := strings.Repeat(" ", (8<<20)-len(call)) + call
	post("/tools", inspected, http.StatusOK)
	post("/tools", inspected+" ", http.StatusRequestEntityTooLarge)
}
