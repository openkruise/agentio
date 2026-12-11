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
	"net/netip"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/go-logr/logr"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	structpb "google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc/attributes"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/mcpacl"
	proxyfilter "github.com/openkruise/agentio/extensions/epe/pkg/filters/proxy"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func upstreamRoute(address string, clear bool) *filter.RouteMutation {
	a := netip.MustParseAddrPort(address)
	return &filter.RouteMutation{Upstream: &filter.UpstreamTarget{Address: &a}, ClearCache: clear}
}

func TestProxyWaitsForRealMCPBodyVerdict(t *testing.T) {
	regs, err := filter.Build(mcpacl.Definition(), proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"allow", "deny"} {
		t.Run(action, func(t *testing.T) {
			proxyCfg, err := regs[1].Parse(json.RawMessage(`{"url":"http://first.example:80"}`))
			if err != nil {
				t.Fatal(err)
			}
			secondCfg, err := regs[1].Parse(json.RawMessage(`{"url":"https://second.example:443"}`))
			if err != nil {
				t.Fatal(err)
			}
			mcpCfg, err := regs[0].Parse(json.RawMessage(`{"defaultAction":"` + action + `"}`))
			if err != nil {
				t.Fatal(err)
			}
			eng := engine.NewEngine(regs, 0)
			units := []filter.Unit{
				{ID: filter.UnitID{Name: "first"}, Cfgs: []any{nil, proxyCfg}},
				{ID: filter.UnitID{Name: "later-mcp"}, Cfgs: []any{mcpCfg, secondCfg}},
			}
			headers := makeRequestHeaders("", "", "POST")
			headers.Headers.Headers = append(headers.Headers.Headers,
				&corev3.HeaderValue{Key: "mcp-protocol-version", RawValue: []byte("2025-06-18")},
				&corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")},
			)
			_, request := attributes.Extract(t.Context(), headers, nil)
			st := &filter.Stream{RequestContext: filter.RequestContext{Request: request}}
			h, err := eng.EvalRequestHeaders(context.Background(), st, units)
			first := upstreamproxy.Endpoint{Host: "first.example", Port: 80}
			if err != nil || !h.NeedsBody() || h.Route == nil || h.Route.Proxy == nil ||
				h.Route.Proxy.Endpoint != first {
				t.Fatalf("headers=%+v err=%v", h, err)
			}
			translated := translateRequestHeadersResult(h, logr.Discard(), filter.CallerContext{})
			if translated[0].GetImmediateResponse() != nil || translated[0].GetDynamicMetadata() != nil {
				t.Fatalf("pending selection released/rejected before body: %v", translated)
			}
			b, err := eng.EvalRequestBody(
				context.Background(),
				st,
				h,
				filter.Body{
					Complete: true,
					Bytes:    []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`),
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			got := translateRequestBodyResult(b, st.Caller)[0].GetImmediateResponse().GetStatus().GetCode()
			if action == "deny" && (got != 403 || b.Route != nil) {
				t.Fatalf("MCP deny lost: %v", b)
			}
			if action == "allow" && got != 503 {
				t.Fatalf("proxy without an authorized origin was allowed: %v", b)
			}
		})
	}
}

func TestRouteTranslation(t *testing.T) {
	for _, address := range []string{"192.0.2.10:443", "[2001:db8::10]:443"} {
		for _, clear := range []bool{false, true} {
			route := upstreamRoute(address, clear)
			headers := translateRequestHeadersResult(
				&engine.RequestHeadersResult{Disposition: engine.DispositionMutated, Route: route},
				logr.Discard(),
				filter.CallerContext{},
			)
			body := translateRequestBodyResult(
				&engine.RequestBodyResult{Disposition: engine.DispositionMutated, Route: route}, filter.CallerContext{},
			)
			for _, response := range []*extProcPb.ProcessingResponse{headers[0], body[0]} {
				if classifyResponse(response, true) != effectMutated {
					t.Fatal("upstream metadata was not recorded as a mutation")
				}
				if classifyResponse(response, false) != effectNone {
					t.Fatal("authorization-only target pinning was recorded as a mutation")
				}
				fields := responseUpstream(response).GetFields()
				if fields[upstreamAddressField].GetStringValue() != address ||
					fields[upstreamIPField].GetStringValue() != route.Upstream.Address.Addr().String() ||
					fields[upstreamPortField].GetStringValue() != "443" {
					t.Fatalf("metadata=%v", fields)
				}
				common := response.GetRequestHeaders().GetResponse()
				if response.GetRequestBody() != nil {
					common = response.GetRequestBody().GetResponse()
				}
				if common.GetClearRouteCache() != clear {
					t.Fatal("cache flag lost")
				}
				if clear && common.GetHeaderMutation() == nil {
					t.Fatal("Envoy ignores clear_route_cache without a header mutation message")
				}
				if len(common.GetHeaderMutation().GetSetHeaders()) != 0 {
					t.Fatal("target translation changed HTTP headers")
				}
			}
		}
	}
	if defaultPassThrough[0].GetDynamicMetadata() != nil || defaultPassThroughBody[0].GetDynamicMetadata() != nil {
		t.Fatal("shared response modified")
	}
}

func TestRouteTranslationMergesWithoutAliasing(t *testing.T) {
	original := cloneResponse(defaultPassThrough[0])
	metadata, err := structpb.NewStruct(map[string]any{
		"other":                map[string]any{"value": "keep"},
		routeMetadataNamespace: map[string]any{"trace": "keep", routeUpstreamField: map[string]any{"extra": "keep"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	original.DynamicMetadata = metadata
	before := proto.Clone(original)
	result := applyRouteMutation(original, upstreamRoute("192.0.2.10:443", false), filter.CallerContext{})
	if !proto.Equal(before, original) {
		t.Fatal("input response modified")
	}
	if responseUpstream(result).GetFields()["extra"].GetStringValue() != "keep" ||
		result.DynamicMetadata.Fields["other"].GetStructValue().Fields["value"].GetStringValue() != "keep" ||
		result.DynamicMetadata.Fields[routeMetadataNamespace].GetStructValue().Fields["trace"].GetStringValue() != "keep" {
		t.Fatal("unrelated metadata lost")
	}
	if applyRouteMutation(
		result,
		upstreamRoute("192.0.2.11:443", false),
		filter.CallerContext{},
	).GetImmediateResponse() ==
		nil {
		t.Fatal("conflicting metadata target accepted")
	}
	invalid := &filter.RouteMutation{Upstream: &filter.UpstreamTarget{}}
	if applyRouteMutation(original, invalid, filter.CallerContext{}).GetImmediateResponse() == nil {
		t.Fatal("invalid target accepted")
	}
	blocked := immediateFromReply(filter.Reply{Status: 403})
	if applyRouteMutation(blocked, upstreamRoute("192.0.2.10:443", true), filter.CallerContext{}) != blocked {
		t.Fatal("blocked response modified")
	}
}

func TestExplicitRouteThroughPolicyEvaluation(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		regs := []filter.Registration{
			fixedRegHeaders("target", filter.Continue(filter.Mutation{Route: upstreamRoute("192.0.2.99:8443", false)})),
		}
		cfgs := []any{struct{}{}}
		if buffered {
			regs = append(regs, fixedReg("body", &bodyProbe{}))
			cfgs = append(cfgs, struct{}{})
		}
		server := NewServer(ServerDeps{
			Registrations: regs,
			Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
				return engine.Resolution{Units: []engine.Unit{{Cfgs: cfgs}}}, nil
			},
		})
		state := newStreamState()
		responses, err := server.HandleRequestHeaders(
			context.Background(),
			makeRequestHeaders("api.example.com:443", "/", "GET"),
			makeAttrsWithLabels("default", "pod", ""),
			state,
		)
		if err != nil {
			t.Fatal(err)
		}
		if buffered {
			if got := responseUpstream(responses[0]).GetFields()[upstreamAddressField].GetStringValue(); got != "192.0.2.99:8443" {
				t.Fatal("route was not selected during headers", got)
			}
			responses, err = server.HandleRequestBody(
				context.Background(),
				&extProcPb.HttpBody{Body: []byte("payload"), EndOfStream: true},
				state,
			)
			if err != nil {
				t.Fatal(err)
			}
		}
		if got := responseUpstream(responses[0]).GetFields()[upstreamAddressField].GetStringValue(); got != "192.0.2.99:8443" {
			t.Fatalf("buffered=%v target=%q response=%v", buffered, got, responses)
		}
	}
}

func TestWithoutUpstreamDoesNotEmitTarget(t *testing.T) {
	for _, branch := range []string{"no-profile", "missing-identity", "bypass", "body"} {
		t.Run(branch, func(t *testing.T) {
			var regs []filter.Registration
			switch branch {
			case "bypass":
				regs = []filter.Registration{fixedRegHeaders("bypass", filter.Bypass())}
			case "body":
				regs = []filter.Registration{fixedReg("body", &bodyProbe{})}
			}
			server := NewServer(ServerDeps{
				Registrations: regs,
				Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
					if len(regs) == 0 {
						return engine.Resolution{}, nil
					}
					return engine.Resolution{Units: []engine.Unit{{Cfgs: []any{struct{}{}}}}}, nil
				},
			})
			attrs := makeAttrsWithLabels("default", "pod", "")
			if branch == "missing-identity" {
				attrs = nil
			}
			// The former automatic-DNS switch must no longer create a target.
			ctx := metadata.NewIncomingContext(
				context.Background(),
				metadata.Pairs("x-agentio-resolve-upstream-dns", "true"),
			)
			state := newStreamState()
			responses, err := server.HandleRequestHeaders(
				ctx,
				makeRequestHeaders("unresolved.invalid:443", "/", "GET"),
				attrs,
				state,
			)
			if err != nil || len(responses) != 1 || responses[0].GetDynamicMetadata() != nil ||
				responses[0].GetImmediateResponse() != nil {
				t.Fatalf("headers=%v err=%v", responses, err)
			}
			if branch == "body" {
				responses, err = server.HandleRequestBody(
					ctx,
					&extProcPb.HttpBody{Body: []byte("payload"), EndOfStream: true},
					state,
				)
				if err != nil || len(responses) != 1 || responses[0].GetDynamicMetadata() != nil ||
					responses[0].GetImmediateResponse() != nil {
					t.Fatalf("body=%v err=%v", responses, err)
				}
			}
		})
	}
}
