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
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestFinalizedProxyDecisionPublishedOnlyAfterMCPBody(t *testing.T) {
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
	for _, action := range []string{"allow", "deny"} {
		t.Run(action, func(t *testing.T) {
			before := calls.Load()
			mcp, err := regs[0].Parse(json.RawMessage(`{"defaultAction":"` + action + `"}`))
			if err != nil {
				t.Fatal(err)
			}
			cfg := proxyfilter.Config{URL: proxy.URL}
			eng := engine.NewEngine(regs, 0)
			units := []filter.Unit{{Cfgs: []any{nil, cfg}}, {Cfgs: []any{mcp, nil}}}
			headers := makeRequestHeaders("203.0.113.10:80", "/tools", "POST")
			headers.Headers.Headers = append(headers.Headers.Headers,
				&corev3.HeaderValue{Key: ":scheme", RawValue: []byte("http")},
				&corev3.HeaderValue{Key: "mcp-protocol-version", RawValue: []byte("2025-06-18")},
				&corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")},
			)
			_, request := attributes.Extract(t.Context(), headers, nil)
			st := &filter.Stream{RequestContext: filter.RequestContext{Request: request}}
			st.Caller.Subject.Workload.UID = "workload"
			h, err := eng.EvalRequestHeaders(t.Context(), st, units)
			if err != nil || !h.NeedsBody() {
				t.Fatalf("headers=%+v err=%v", h, err)
			}
			server := NewServer(ServerDeps{AuthorizeRequest: egressauthz.NewAggregate(dns.NewClient(nil, 0)).Authorize})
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
			if decision.ProxyURL != proxy.URL || !decision.ProxyAddress.IsValid() {
				t.Fatalf("invalid final native verdict: %+v", decision)
			}
			if classifyResponse(response, false) != effectMutated {
				t.Fatal("final proxy verdict must count as an audit mutation")
			}
			if calls.Load() != before {
				t.Fatal("EPE final verdict dialed the business proxy")
			}

		})
	}
}

func TestExplicitCONNECTWithProxySelection(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []bool{false, true} {
		server := NewServer(ServerDeps{
			Registrations: regs,
			Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
				if !selected {
					return engine.Resolution{}, nil
				}
				return engine.Resolution{Units: []filter.Unit{
					{Cfgs: []any{proxyfilter.Config{URL: "http://proxy.example:80"}}},
				}}, nil
			},
		})
		responses, err := server.HandleRequestHeaders(t.Context(),
			makeRequestHeaders("origin.example:443", "", "CONNECT"),
			makeAttrsWithLabels("ns", "pod", ""), newStreamState())
		if err != nil || len(responses) != 1 {
			t.Fatalf("CONNECT selected=%t: %v %v", selected, responses, err)
		}
		response := responses[0]
		if reply := response.GetImmediateResponse(); selected && reply.GetStatus().GetCode() != 403 || !selected && reply != nil {
			t.Fatalf("CONNECT selected=%t: %v", selected, response)
		}
		if response.GetDynamicMetadata().GetFields()[proxyMetadataNamespace] != nil {
			t.Fatalf("CONNECT emitted proxy metadata: %v", response)
		}
	}
}

func TestProxyRealFinalAuthorizerResolvesOriginAndPinsProxy(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	var resolvedHost string
	client := dns.NewClient(dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
		resolvedHost = host
		return dns.LookupResult{Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.10")}}, nil
	}), 0)
	s := NewServer(ServerDeps{
		Registrations:    regs,
		AuthorizeRequest: egressauthz.NewAggregate(client).Authorize,
		Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{
				Units: []filter.Unit{
					{
						Cfgs: []any{
							proxyfilter.Config{URL: "http://192.0.2.20:8080"},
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
	state := newStreamState()
	responses, err := s.HandleRequestHeaders(t.Context(), headers, attrs, state)
	if err != nil || len(responses) != 1 {
		t.Fatalf("authorization failed: %v %v", responses, err)
	}
	if responses[0].GetImmediateResponse() != nil {
		t.Fatalf("proxy request refused: %v", responses)
	}
	if resolvedHost != "target.invalid" {
		t.Fatalf("resolved host = %q, want the request origin", resolvedHost)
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
		d.ProxyURL != "http://192.0.2.20:8080" ||
		d.ProxyAddress.String() != "192.0.2.20:8080" {
		t.Fatalf("target changed: %+v %v", d, err)
	}
}
