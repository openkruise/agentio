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
package extproc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/go-logr/logr"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc/attributes"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/mcpacl"
	proxyfilter "github.com/openkruise/agentio/extensions/epe/pkg/filters/proxy"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestProxyDecisionPreservesOriginFormWithoutChangingAuthority(t *testing.T) {
	for _, path := range []string{"/v1?", "//other.invalid/path", "/a%2Fb?x=%2F"} {
		parts := strings.SplitN(path, "?", 2)
		request := httpreq.HTTPRequest{
			Host:    "target.invalid",
			Port:    80,
			Scheme:  "http",
			Method:  "GET",
			Path:    parts[0],
			Headers: map[string]string{":path": path},
		}
		if len(parts) == 2 {
			request.RawQuery = parts[1]
		}
		stream := &filter.Stream{RequestContext: filter.RequestContext{Request: request}}
		stream.Caller.Subject.Workload.UID = "workload"
		route := &filter.RouteMutation{
			Proxy: &filter.ProxySelection{
				URL:           "http://proxy.invalid:80",
				ProfileUID:    "profile",
				PolicyVersion: upstreamproxy.Version([]byte("policy")),
				Address:       netip.MustParseAddrPort("192.0.2.20:80"),
			},
		}
		decision, err := proxyDecision(stream, route, nil)
		if err != nil || decision.Binding.Path != path || decision.Binding.Authority != "target.invalid:80" {
			t.Fatalf("origin form changed for %q: %+v %v", path, decision.Binding, err)
		}
	}
}

func TestFinalizedProxyDecisionConsumedOnlyAfterMCPBody(t *testing.T) {
	var calls atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if _, err := io.WriteString(w, "authorized proxy"); err != nil {
			t.Error(err)
		}
	}))
	defer proxy.Close()
	regs, err := filter.Build(mcpacl.Definition(), proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	version := upstreamproxy.Version([]byte("accepted policy bytes"))
	for _, action := range []string{"allow", "deny"} {
		t.Run(action, func(t *testing.T) {
			before := calls.Load()
			mcp, err := regs[0].Parse(json.RawMessage(`{"defaultAction":"` + action + `"}`))
			if err != nil {
				t.Fatal(err)
			}
			cfg := proxyfilter.Config{URL: proxy.URL, ProfileUID: "profile", PolicyVersion: version, RuleIndex: 0}
			eng := engine.NewEngine(regs, 0)
			units := []filter.Unit{{Cfgs: []any{nil, cfg}}, {Cfgs: []any{mcp, nil}}}
			st := &filter.Stream{
				RequestContext: filter.RequestContext{
					ProxyProtocol: proxyProtocolV1,
					Request: httpreq.HTTPRequest{
						Scheme: "http",
						Host:   "target.invalid",
						Port:   80,
						Path:   "/tools",
						Method: "POST",
						Headers: map[string]string{
							"mcp-protocol-version": "2025-06-18",
							"content-type":         "application/json",
						},
					},
				},
			}
			st.Caller.Subject.Workload.UID = "workload"
			h, err := eng.EvalRequestHeaders(t.Context(), st, units)
			if err != nil || !h.NeedsBody() {
				t.Fatalf("headers=%+v err=%v", h, err)
			}
			server := NewServer(ServerDeps{AuthorizeRequest: egressauthz.NewAggregate(nil).Authorize})
			route, reply := server.authorize(t.Context(), st, h.HeaderOps, h.Route)
			if reply != nil {
				t.Fatalf("proxy authorization failed: %+v", reply)
			}
			h.Route = route
			response := translateProxyHeaders(st, h, logr.Discard())[0]
			if response.GetImmediateResponse() != nil || response.GetDynamicMetadata() != nil {
				t.Fatalf("decision published before body: %v", response)
			}
			body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`)
			b, err := eng.EvalRequestBody(t.Context(), st, h, filter.Body{Complete: true, Bytes: body})
			if err != nil {
				t.Fatal(err)
			}
			response = translateProxyBody(st, b)[0]
			if action == "deny" {
				if response.GetImmediateResponse().GetStatus().GetCode() != 403 ||
					response.GetDynamicMetadata() != nil ||
					calls.Load() != before {
					t.Fatalf("body deny reached upstream: %v", response)
				}
				return
			}
			encoded := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()["decision"].GetStringValue()
			var decision upstreamproxy.Decision
			if err := json.Unmarshal([]byte(encoded), &decision); err != nil {
				t.Fatal(err)
			}
			gateway, err := upstreamproxy.NewGateway(nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gateway.Close()
			if err := gateway.Install(
				[]upstreamproxy.RuleOutlet{{ProfileUID: "profile", PolicyVersion: version, ProxyURL: proxy.URL}},
			); err != nil {
				t.Fatal(err)
			}
			binding := upstreamproxy.Binding{
				WorkloadUID: "workload",
				Scheme:      "http",
				Authority:   "target.invalid:80",
				Method:      "POST",
				Path:        "/tools",
			}
			permit, err := gateway.Prepare(decision, binding)
			if err != nil {
				t.Fatal(err)
			}
			if calls.Load() != before {
				t.Fatal("issuing a permit opened the proxy")
			}
			req, err := http.NewRequest("POST", "http://target.invalid:80/tools", strings.NewReader(string(body)))
			if err != nil {
				t.Fatal(err)
			}
			forwarded, err := gateway.Forward(req, permit)
			if err != nil {
				t.Fatal(err)
			}
			if err := forwarded.Body.Close(); err != nil {
				t.Error(err)
			}
			if calls.Load() != before+1 {
				t.Fatal("authorized request did not reach selected proxy")
			}
		})
	}
}

func TestProxyManagedCONNECTRejectedWithoutMatchingHTTPRules(t *testing.T) {
	s := NewServer(
		ServerDeps{
			Resolve: func(_ context.Context, _ subject.Subject, _ *httpreq.HTTPRequest) (engine.Resolution, error) {
				return engine.Resolution{ProxyManaged: true}, nil
			},
		},
	)
	response, err := s.HandleRequestHeaders(
		t.Context(),
		makeRequestHeaders("proxy.example:443", "", "CONNECT"),
		makeAttrsWithLabels("ns", "pod", ""),
		newStreamState(),
	)
	if err != nil || len(response) != 1 || response[0].GetImmediateResponse().GetStatus().GetCode() != 403 {
		t.Fatalf("managed CONNECT accepted: %v %v", response, err)
	}
}

func TestProxyManagedUnselectedRequestStillCompletesExistingAuthorization(t *testing.T) {
	s := NewServer(
		ServerDeps{Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{ProxyManaged: true}, nil
		}},
	)
	responses, err := s.HandleRequestHeaders(
		t.Context(),
		makeRequestHeaders("internal.example:80", "/", "GET"),
		makeAttrsWithLabels("ns", "pod", ""),
		newStreamState(),
	)
	if err != nil || len(responses) != 1 || responses[0].GetImmediateResponse() != nil {
		t.Fatalf("unselected request denied: %v %v", responses, err)
	}
	metadata := responses[0].GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue()
	if !metadata.GetFields()["checked"].GetBoolValue() || metadata.GetFields()["decision"] != nil {
		t.Fatalf("invalid unselected completion: %v", metadata)
	}
}

func TestProxyRealFinalAuthorizerDoesNotUseTargetDNSOrRouteIP(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	version := upstreamproxy.Version([]byte("policy"))
	for _, capable := range []bool{false, true} {
		t.Run(fmt.Sprint(capable), func(t *testing.T) {
			s := NewServer(ServerDeps{
				Registrations:    regs,
				AuthorizeRequest: egressauthz.NewAggregate(nil).Authorize,
				Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
					return engine.Resolution{
						ProxyManaged: true,
						Units: []filter.Unit{
							{
								Cfgs: []any{
									proxyfilter.Config{
										URL:           "http://192.0.2.20:8080",
										ProfileUID:    "profile",
										PolicyVersion: version,
									},
								},
							},
						},
					}, nil
				},
			})
			headers := makeRequestHeaders("TARGET.Invalid.:9443", "/v1", "GET")
			headers.EndOfStream = true
			headers.Headers.Headers = append(
				headers.Headers.Headers,
				&corev3.HeaderValue{Key: ":scheme", RawValue: []byte("https")},
			)
			attrs := makeAttrsWithLabels("ns", "pod", "")
			attrs[attributes.ExtProcAttrsKey].Fields[attributes.FilterStateWorkloadUID] = structpb.NewStringValue(
				"workload",
			)
			attrs[attributes.ExtProcAttrsKey].Fields[attributes.FilterStateRouteUpstream] = structpb.NewStringValue(
				"10.1.2.3:443",
			)
			attrs[attributes.ExtProcAttrsKey].Fields[attributes.AttrDestinationAddress] = structpb.NewStringValue(
				"192.0.2.1:8443",
			)
			attrs[attributes.ExtProcAttrsKey].Fields[attributes.AttrDestinationPort] = structpb.NewNumberValue(8443)
			if capable {
				attrs[attributes.ExtProcAttrsKey].Fields["filter_state['agentio.proxy.protocol']"] = structpb.NewStringValue(
					proxyProtocolV1,
				)
			}
			responses, err := s.HandleRequestHeaders(t.Context(), headers, attrs, newStreamState())
			if err != nil || len(responses) != 1 {
				t.Fatalf("authorization failed: %v %v", responses, err)
			}
			if !capable {
				if responses[0].GetImmediateResponse().GetDetails() != "agentio_proxy_dataplane_unavailable" {
					t.Fatalf("proxy selection lost at authorization: %v", responses)
				}
				return
			}
			if responses[0].GetImmediateResponse() != nil {
				t.Fatalf("capable stream refused: %v", responses)
			}
			metadata := responses[0].GetDynamicMetadata()
			if metadata.GetFields()["agentio.route"] != nil {
				t.Fatalf("ServiceEntry IP escaped proxy path: %v", metadata)
			}
			var d upstreamproxy.Decision
			if err := json.Unmarshal(
				[]byte(metadata.GetFields()["agentio.proxy"].GetStructValue().GetFields()["decision"].GetStringValue()),
				&d,
			); err != nil ||
				d.Binding.Authority != "target.invalid:8443" ||
				d.ProxyAddress.String() != "192.0.2.20:8080" {
				t.Fatalf("target changed: %+v %v", d, err)
			}
		})
	}
}
