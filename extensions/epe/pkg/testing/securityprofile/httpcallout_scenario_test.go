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

package securityprofile

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
)

func TestScenario_HTTPCalloutPublicAPI(t *testing.T) {
	for _, tc := range []struct {
		kind      string
		requestID string
	}{
		{kind: "SecurityProfile", requestID: "caller-request-id"},
		{kind: "GlobalSecurityProfile"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var mu sync.Mutex
			ids := make(map[httpcallout.Phase][]string)
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var inv httpcallout.Invocation
				if err := json.NewDecoder(r.Body).Decode(&inv); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				phase := inv.Phase()
				mu.Lock()
				ids[phase] = append(ids[phase], r.Header.Get("X-Request-ID"))
				mu.Unlock()
				if phase == httpcallout.PhaseRequest {
					if inv.Request == nil || inv.Request.Body == nil ||
						!slices.Equal(*inv.Request.Body, []byte{0xff, 'b', 'c'}) ||
						!slices.Equal(inv.Request.Headers["x-id"], []string{"first", "", "123"}) ||
						len(inv.Request.Headers) != 1 {
						t.Errorf("request disclosure = %+v", inv.Request)
					}
					if _, err := fmt.Fprint(
						w,
						`{"action":"continue","request":{"headers":[{"operation":"set","name":"x-scanned","value":"yes"}]}}`,
					); err != nil {
						t.Error(err)
					}
				} else {
					if inv.Request != nil || inv.Response == nil || inv.Response.Body == nil ||
						string(*inv.Response.Body) != "12345" || inv.Response.Headers["set-cookie"] != nil ||
						!slices.Equal(inv.Response.Headers["www-authenticate"], []string{"Basic", "Bearer"}) {
						t.Errorf("response disclosure = %+v request=%+v", inv.Response, inv.Request)
					}
					if _, err := fmt.Fprint(
						w,
						`{"action":"continue","response":{"headers":[{"operation":"set","name":"x-scanned","value":"yes"}]}}`,
					); err != nil {
						t.Error(err)
					}
				}
			}))
			defer endpoint.Close()
			providers := &extensionprovider.Registry{}
			defer providers.Close()
			if err := providers.Apply(
				&configv1.AgentioConfig{
					ExtensionProviders: []*configv1.ExtensionProvider{
						{
							Name: "scanner",
							Provider: &configv1.ExtensionProvider_HttpCallout{
								HttpCallout: &configv1.HTTPCalloutProvider{Url: endpoint.URL},
							},
						},
					},
				},
				nil,
			); err != nil {
				t.Fatal(err)
			}
			h := New(t, Options{Providers: providers})
			namespace := ""
			if tc.kind == "SecurityProfile" {
				namespace = "  namespace: test-ns\n"
			}
			h.Fixture.ApplyYAML(fmt.Sprintf(`apiVersion: agents.kruise.io/v1alpha1
kind: %s
metadata:
  name: scanner
%sspec:
  selector: {}
  rules:
  - name: scan
    match: &scanMatch
    - domains: ["*"]
      headers:
      - {name: x-id, type: Exact, value: "123"}
    actions: &scanAction
      httpCallout:
        provider: {name: scanner}
        request:
          headers: {enabled: true, filter: {allowList: [x-id]}}
          body: {enabled: true, maxBytes: 3}
        response:
          headers: {enabled: true, filter: {denyList: [set-cookie]}}
          body: {enabled: true, maxBytes: 5}
  - name: scan-again
    match: *scanMatch
    actions: *scanAction
`, tc.kind, namespace))
			request := enginetest.NewRequest("POST", "api.example.com", "/").
				Workload("test-ns", "sandbox", nil).
				Header("X-Id", "first").
				Header("x-id", "").
				Header("x-id", "123").
				Header("authorization", "secret").
				Body([]byte{0xff, 'b', 'c'}).
				ResponseHeaders(200).
				ResponseHeader("set-cookie", "secret").
				ResponseHeader("www-authenticate", "Basic").
				ResponseHeader("WWW-Authenticate", "Bearer").
				ResponseBody([]byte("12345"))
			if tc.requestID != "" {
				request.RequestID(tc.requestID)
			}
			v := h.Run(t, request)
			v.RequireHeader(t, "x-scanned", "yes")
			v.RequireResponseHeader(t, "x-scanned", "yes")
			mu.Lock()
			defer mu.Unlock()
			requestIDs, responseIDs := ids[httpcallout.PhaseRequest], ids[httpcallout.PhaseResponse]
			if len(requestIDs) != 2 || len(responseIDs) != 2 {
				t.Fatalf("request IDs = %q, response IDs = %q, want two calls per phase", requestIDs, responseIDs)
			}
			id := requestIDs[0]
			if id == "" || requestIDs[1] != id || responseIDs[0] != id || responseIDs[1] != id {
				t.Errorf("request IDs = %q, response IDs = %q, want one shared ID", requestIDs, responseIDs)
			}
			if tc.requestID == "" {
				if _, err := uuid.Parse(id); err != nil {
					t.Errorf("X-Request-ID = %q, want a generated UUID", id)
				}
			} else if id != tc.requestID {
				t.Errorf("X-Request-ID = %q, want %q from the original request", id, tc.requestID)
			}
		})
	}
}

func TestScenario_HTTPCalloutMissingProviderFailureStrategy(t *testing.T) {
	for _, strategy := range []string{"Block", "Allow", "Ignore"} {
		t.Run(strategy, func(t *testing.T) {
			h := New(t, Options{})
			h.Fixture.ApplyYAML(fmt.Sprintf(`apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata: {name: scanner, namespace: test-ns}
spec:
  selector: {}
  rules:
  - name: scan
    match:
    - domains: ["*"]
    actions:
      httpCallout:
        provider: {name: missing}
        request: {}
        failStrategy: %s
`, strategy))
			v := h.Run(t, enginetest.NewRequest("GET", "api.example.com", "/").Workload("test-ns", "sandbox", nil))
			entry := accessLogEntry(t, v)
			if strategy == "Block" {
				v.RequireBlocked(t, http.StatusInternalServerError)
				if entry.Outcome != "blocked" || !slices.Equal(entry.Reasons, []string{"filter_failed_closed"}) ||
					entry.ResponseCodeDetails != "epe_request_headers_failed_closed" {
					t.Fatalf("fail-closed audit = %+v", entry)
				}
			} else {
				v.RequireBypassed(t)
				if entry.Outcome != "bypassed" || !slices.Equal(entry.Reasons, []string{"filter_failed_open"}) ||
					entry.ResponseCodeDetails != "" {
					t.Fatalf("fail-open audit = %+v", entry)
				}
			}
		})
	}
}
