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
	"slices"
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

func TestProxyOriginAfterAuthorityRewrite(t *testing.T) {
	server := NewServer(ServerDeps{AuthorizeRequest: egressauthz.NewAggregate(nil).Authorize})
	st := &filter.Stream{RequestContext: filter.RequestContext{Request: httpreq.HTTPRequest{
		Method:  "GET",
		Scheme:  "http",
		Host:    "origin.test",
		Port:    80,
		Headers: httpreq.Headers{":authority": {"origin.test"}, ":scheme": {"http"}, ":method": {"GET"}},
	}}}
	route := &filter.RouteMutation{Proxy: &filter.ProxySelection{}}
	for _, tc := range []struct {
		name  string
		value string
		want  string
	}{
		{":authority", "Gateway.test.", "Gateway.test."},
		{"Host", "Gateway.test.:80", "gateway.test:80"},
		{":authority", "[2001:db8::1]", "[2001:db8::1]"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			ops := []filter.HeaderOp{
				{Kind: filter.HeaderSet, Name: ":authority", Value: "first.test:8080"},
				{Kind: filter.HeaderSet, Name: tc.name, Value: tc.value},
			}
			got, reply := server.authorize(t.Context(), st, ops, route)
			if reply != nil {
				t.Fatalf("proxy authorization failed: %+v", reply)
			}
			if got.Proxy.OriginAuthority != tc.want {
				t.Fatalf("proxy origin = %q, want %q", got.Proxy.OriginAuthority, tc.want)
			}
			if st.Request.Headers.Last(":authority") != "origin.test" || route.Proxy.OriginAuthority != "" {
				t.Fatal("authorization changed the original request or proxy selection")
			}
		})
	}
}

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
	secondProxy, err := regs[1].Parse(json.RawMessage(`{"url":"https://second.example:443"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		action   string
		laterMCP bool
	}{
		{name: "same rule allows", action: "allow"},
		{name: "same rule denies", action: "deny"},
		{name: "later denial skipped", action: "deny", laterMCP: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			mcp, err := regs[0].Parse(json.RawMessage(`{"defaultAction":"` + tc.action + `"}`))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := upstreamproxy.Parse(proxy.URL)
			if err != nil {
				t.Fatal(err)
			}
			eng := engine.NewEngine(regs, 0)
			units := []filter.Unit{{Cfgs: []any{mcp, cfg}}, {Cfgs: []any{nil, secondProxy}}}
			if tc.laterMCP {
				units[0].Cfgs[0], units[1].Cfgs[0] = nil, mcp
			}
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
			if err != nil || h.Disposition != engine.DispositionBypassed || h.NeedsBody() == tc.laterMCP ||
				h.Route == nil || h.Route.Proxy == nil || h.Route.Proxy.Endpoint != cfg {
				t.Fatalf("headers=%+v err=%v", h, err)
			}
			server := NewServer(ServerDeps{AuthorizeRequest: egressauthz.NewAggregate(dns.NewClient(nil, 0)).Authorize})
			route, reply := server.authorize(t.Context(), st, h.HeaderOps, h.Route)
			if reply != nil {
				t.Fatalf("proxy authorization failed: %+v", reply)
			}
			h.Route = route
			response := translateRequestHeadersResult(h, logr.Discard(), st.Caller)[0]
			if tc.laterMCP {
				fields := response.GetDynamicMetadata().GetFields()[proxyMetadataNamespace].GetStructValue().GetFields()
				if fields[proxyAddressField].GetStringValue() != proxy.Listener.Addr().String() {
					t.Fatalf("expected immediate proxy selection: %v", response)
				}
				return
			}
			if response.GetImmediateResponse() != nil || response.GetDynamicMetadata() != nil ||
				response.GetRequestHeaders().GetResponse().GetClearRouteCache() {
				t.Fatalf("decision published before body: %v", response)
			}
			body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`)
			b, err := eng.EvalRequestBody(t.Context(), st, h, filter.Body{Complete: true, Bytes: body})
			if err != nil {
				t.Fatal(err)
			}
			response = translateRequestBodyResult(b, st.Caller)[0]
			if tc.action == "deny" {
				if b.Route != nil || response.GetImmediateResponse().GetStatus().GetCode() != 403 ||
					response.GetDynamicMetadata() != nil ||
					calls.Load() != before {
					t.Fatalf("body deny reached upstream: %v", response)
				}
				return
			}
			fields := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()
			wantAddress := proxy.Listener.Addr().String()
			if fields["address"].GetStringValue() != wantAddress || fields["scheme"].GetStringValue() != "http" ||
				fields["origin_authority"].GetStringValue() != "203.0.113.10:80" ||
				!response.GetRequestBody().GetResponse().GetClearRouteCache() {
				t.Fatalf("invalid final proxy verdict: %v", fields)
			}
			want := []string{"upstream_target_overridden"}
			if got := classifyResponse(response, false).mutationReasons; !slices.Equal(got, want) {
				t.Fatalf("proxy mutation reasons = %v, want %v", got, want)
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
					{Cfgs: []any{upstreamproxy.Endpoint{Host: "proxy.example", Port: 80}}},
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
		reply := response.GetImmediateResponse()
		if selected && reply.GetStatus().GetCode() != 403 || !selected && reply != nil {
			t.Fatalf("CONNECT selected=%t: %v", selected, response)
		}
		if response.GetDynamicMetadata().GetFields()[proxyMetadataNamespace] != nil {
			t.Fatalf("CONNECT emitted proxy metadata: %v", response)
		}
	}
}

func TestProxyWithoutTCPChecksPreservesAuthorityWithoutDNS(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	client := dns.NewClient(
		dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
			t.Errorf("unexpected EPE DNS lookup for %q", host)
			return dns.LookupResult{}, dns.ErrNoAddresses
		}),
		0,
	)
	s := NewServer(ServerDeps{
		Registrations:    regs,
		AuthorizeRequest: egressauthz.NewAggregate(client).Authorize,
		Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{
				Units: []filter.Unit{
					{
						Cfgs: []any{
							upstreamproxy.Endpoint{Host: "proxy.example", Port: 8080},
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
	metadata := responses[0].GetDynamicMetadata()
	if metadata.GetFields()["agentio.route"] != nil {
		t.Fatalf("ServiceEntry IP escaped proxy path: %v", metadata)
	}
	fields := metadata.GetFields()["agentio.proxy"].GetStructValue().GetFields()
	if fields["address"].GetStringValue() != "proxy.example:8080" ||
		fields["scheme"].GetStringValue() != "http" || fields["origin_authority"].GetStringValue() != "target.invalid:8443" || !responses[0].GetRequestHeaders().GetResponse().GetClearRouteCache() {
		t.Fatalf("unexpected proxy: %v", fields)
	}
}

func TestProxyVerdictRequiresWorkloadIdentityAndOrigin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		uid    string
		origin string
	}{
		{"missing workload", "", "origin.example:443"},
		{"missing origin", "workload", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := &filter.RouteMutation{Proxy: &filter.ProxySelection{
				Endpoint:        upstreamproxy.Endpoint{Host: "proxy.example", Port: 80},
				OriginAuthority: tc.origin,
			}}
			caller := filter.CallerContext{Subject: subject.Subject{Workload: subject.Workload{UID: tc.uid}}}
			response := applyRouteMutation(defaultPassThrough[0], route, caller)
			if response.GetImmediateResponse().GetStatus().GetCode() != 503 || response.GetDynamicMetadata() != nil {
				t.Fatalf("unexpected proxy verdict: %v", response)
			}
		})
	}
}

func TestHTTPSProxyMetadataCarriesTheProxyServerName(t *testing.T) {
	caller := filter.CallerContext{
		Subject: subject.Subject{Workload: subject.Workload{UID: "workload"}},
	}
	for _, tc := range []struct {
		url        string
		address    string
		serverName string
	}{
		{"https://PROXY.test.:8443", "proxy.test:8443", "proxy.test"},
		{"https://[2001:0db8::20]:8443", "[2001:db8::20]:8443", "2001:db8::20"},
	} {
		endpoint, err := upstreamproxy.Parse(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		response := applyRouteMutation(defaultPassThrough[0], &filter.RouteMutation{
			Proxy:      &filter.ProxySelection{Endpoint: endpoint, OriginAuthority: "origin.example:443"},
			ClearCache: true,
		}, caller)
		fields := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()
		wantSNI := tc.serverName
		if _, err := netip.ParseAddr(tc.serverName); err == nil {
			wantSNI = ""
		}
		if fields["sni"].GetStringValue() != wantSNI {
			t.Errorf("%s: proxy SNI=%q, want %q", tc.url, fields["sni"].GetStringValue(), wantSNI)
		}
		if fields["address"].GetStringValue() != tc.address || fields["scheme"].GetStringValue() != "https" ||
			fields["server_name"].GetStringValue() != tc.serverName || fields["origin_authority"].GetStringValue() != "origin.example:443" {
			t.Errorf("%s: unexpected proxy metadata %v", tc.url, fields)
		}
	}
}
