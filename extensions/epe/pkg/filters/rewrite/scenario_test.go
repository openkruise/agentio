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

package rewrite_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/openkruise/agentio/extensions/epe/pkg/credential/credentialtest"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/rewrite"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
	"github.com/openkruise/agentio/pkg/dns"
)

func TestRewriteRequestHeaders(t *testing.T) {
	for _, tc := range []struct {
		name      string
		payload   string
		path      string
		authority string
		wantPath  string
	}{
		{
			"model gateway", `{"authority":"llm.example:8443","path":{"prefix":{"match":"/","replacement":"/openai/"}}}`,
			"/v1/chat/completions?x=a%2Fb&x=+&q=?", "llm.example:8443", "/openai/v1/chat/completions?x=a%2Fb&x=+&q=?",
		},
		{
			"authority only", `{"authority":"gateway.example"}`,
			"/v1/responses", "gateway.example", "",
		},
		{
			"fixed path and empty query", `{"path":{"value":"/services/github/mcp"}}`,
			"/mcp?", "", "/services/github/mcp?",
		},
		{
			"replace leading prefix once", `{"path":{"prefix":{"match":"/v1/","replacement":"/v2/"}}}`,
			"/v1/a%2Fb//v1/c", "", "/v2/a%2Fb//v1/c",
		},
		{
			"literal prefix within a segment", `{"path":{"prefix":{"match":"/v1","replacement":"/v2"}}}`,
			"/v1beta/models?", "", "/v2beta/models?",
		},
		{
			"strip prefix", `{"path":{"prefix":{"match":"/openai/","replacement":"/"}}}`,
			"/openai/v1/responses", "", "/v1/responses",
		},
		{
			"model gateway numbered captures",
			`{"authority":"llm.example","path":{"regex":{
				"pattern":"^/openai/deployments/([^/]+)/(.*)$","replacement":"/models/$1/v1/$2"
			}}}`,
			"/openai/deployments/gpt-4o/chat/completions?x=a%2Fb&x=+",
			"llm.example", "/models/gpt-4o/v1/chat/completions?x=a%2Fb&x=+",
		},
		{
			"MCP gateway named captures",
			`{"path":{"regex":{
				"pattern":"/tenants/(?P<tenant>[^/]+)/mcp/(?P<service>[^/]+)",
				"replacement":"/services/${service}/tenants/$tenant/mcp"
			}}}`,
			"/tenants/a%2Fb/mcp/github?", "", "/services/github/tenants/a%2Fb/mcp?",
		},
		{
			"full alternative and literal dollar",
			`{"path":{"regex":{"pattern":"/v1|/v1/chat","replacement":"$0/$$"}}}`,
			"/v1/chat", "", "/v1/chat/$",
		},
		{
			"capture supplies leading slash",
			`{"path":{"regex":{"pattern":"/api(/.*)","replacement":"${1}beta"}}}`,
			"/api/v1", "", "/v1beta",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := enginetest.NewSingleFilter(
				t,
				enginetest.SingleFilter{Definition: rewrite.Definition(), Payload: tc.payload},
			)
			v := h.Run(
				t,
				enginetest.NewRequest("POST", "api.example", tc.path).Scheme("https").Workload("default", "agent", nil),
			)
			v.RequireOutcome(t, "mutated")
			wantOps := 0
			if tc.authority != "" {
				v.RequireHeader(t, ":authority", tc.authority)
				wantOps++
			}
			if tc.wantPath != "" {
				v.RequireHeader(t, ":path", tc.wantPath)
				wantOps++
			}
			if len(v.RequestHeaderOps) != wantOps || v.ModeOverride != nil {
				t.Fatalf("unexpected operations or phase subscription: %v", v.Raw)
			}
			if clear := v.Raw[0].GetRequestHeaders().GetResponse().GetClearRouteCache(); clear != (tc.authority != "") {
				t.Errorf("clear route cache = %t for %s", clear, tc.payload)
			}
		})
	}
}

func TestRewriteRejectsTunnelAndPrefixMismatch(t *testing.T) {
	h := enginetest.NewSingleFilter(t, enginetest.SingleFilter{
		Definition: rewrite.Definition(),
		Payload:    `{"authority":"gateway.example","path":{"prefix":{"match":"/v1/","replacement":"/openai/"}}}`,
	})
	for _, req := range []*enginetest.RequestBuilder{
		enginetest.NewRequest("POST", "api.example", "/v10/chat"),
		enginetest.NewRequest("POST", "api.example", "/V1/chat"),
		enginetest.NewRequest("CONNECT", "api.example:443", "/v1/chat"),
	} {
		v := h.Run(t, req.Workload("default", "agent", nil))
		v.RequireBlocked(t, 403)
		if len(v.RequestHeaderOps) != 0 {
			t.Fatalf("partial rewrite on rejection: %v", v.Raw)
		}
	}
}

func TestRegexRewriteRejectsPartialMatchAndInvalidResult(t *testing.T) {
	h := enginetest.NewSingleFilter(t, enginetest.SingleFilter{
		Definition: rewrite.Definition(),
		Payload:    `{"authority":"gateway.example","path":{"regex":{"pattern":"/v1(/?[^/]+)","replacement":"$1"}}}`,
	})
	for _, tc := range []struct {
		path    string
		details string
	}{
		{"/prefix/v1/chat", "agentio_rewrite_regex_mismatch"},
		{"/v1/chat/extra", "agentio_rewrite_regex_mismatch"},
		{"/v1chat", "agentio_rewrite_invalid_path"},
	} {
		v := h.Run(t, enginetest.NewRequest("POST", "api.example", tc.path).Workload("default", "agent", nil))
		v.RequireBlocked(t, 403)
		if v.ImmediateDetails != tc.details || len(v.RequestHeaderOps) != 0 {
			t.Fatalf("%s: unexpected rejection: %v", tc.path, v.Raw)
		}
	}
}

// Authorize the gateway before buffering. Commit the credential and the
// rewritten authority and path together after the body check.
func TestMCPRewriteWithBodyCheck(t *testing.T) {
	provider := credentialtest.NewAPIKeyProvider(t, "mcp-key")
	inject := tokentransform.NewDefinition(tokentransform.Deps{
		ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil),
	})
	regs, err := filter.Build(enginetest.BodyGate(), inject, rewrite.Definition())
	if err != nil {
		t.Fatal(err)
	}
	cfgs, errs := filter.Project(regs, map[string]json.RawMessage{
		"bodycheck": json.RawMessage(`{}`),
		tokentransform.FilterName: json.RawMessage(`{
			"credentialRef":{"credentialProvider":{"name":"mcp"}},
			"apiKey":{
				"targetHeaders":{"names":["authorization"]},
				"value":{"template":"Bearer {{ .Token }}"}
			}
		}`),
		rewrite.FilterName: json.RawMessage(`{"authority":"mcp.example","path":{"value":"/services/github/mcp"}}`),
	})
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	client := dns.NewClient(
		dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
			if host != "mcp.example" {
				t.Errorf("resolved %q instead of rewritten authority", host)
			}
			return dns.LookupResult{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}, nil
		}),
		time.Second,
	)
	h := enginetest.New(t, enginetest.Options{
		Registrations: regs,
		Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{Units: []engine.Unit{{Cfgs: cfgs}}}, nil
		},
		AuthorizeRequest: egressauthz.NewAggregate(client).Authorize,
	})
	v := h.Run(t, enginetest.NewRequest("POST", "github.example:8443", "/mcp?session=a%2fb").
		Scheme("https").Workload("default", "agent", nil).
		SandboxToken("request-1", "sandbox-token", "sandbox-client").Body([]byte("payload")))
	if v.Err != nil || len(v.Raw) != 2 {
		t.Fatalf("expected buffered headers and body: %v, %v", v.Err, v.Raw)
	}
	headers := enginetest.ParseVerdict(v.Raw[:1], nil)
	headers.RequireUpstream(t, "192.0.2.10:443")
	if len(headers.RequestHeaderOps) != 0 {
		t.Fatal("rewrite committed before body check")
	}
	body := enginetest.ParseVerdict(v.Raw[1:], nil)
	body.RequireHeader(t, "authorization", "Bearer mcp-key")
	body.RequireHeader(t, ":authority", "mcp.example")
	body.RequireHeader(t, ":path", "/services/github/mcp?session=a%2fb")
	if !v.Raw[1].GetRequestBody().GetResponse().GetClearRouteCache() {
		t.Fatal("authority change did not invalidate the route")
	}
}
