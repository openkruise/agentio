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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"

	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
)

func TestScenario_HTTPCalloutPublicAPI(t *testing.T) {
	for _, kind := range []string{"SecurityProfile", "GlobalSecurityProfile"} {
		t.Run(kind, func(t *testing.T) {
			var calls atomic.Int32
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var event ext.ProcessingRequest
				payload, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				if err := protojson.Unmarshal(payload, &event); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				n := calls.Add(1)
				var name string
				var headers *ext.HttpHeaders
				var expected map[string][]string
				switch n {
				case 1:
					name, headers = "request_headers", event.GetRequestHeaders()
					expected = map[string][]string{"x-id": {"first", "", "123"}}
				case 2:
					name = "request_body"
					if body := event.GetRequestBody(); body == nil || string(body.Body) != "abc" || !body.EndOfStream {
						t.Errorf("request body = %v", body)
					}
				case 3:
					name, headers = "response_headers", event.GetResponseHeaders()
					expected = map[string][]string{"www-authenticate": {"Basic", "Bearer"}}
				case 4:
					name = "response_body"
					if body := event.GetResponseBody(); body == nil || string(body.Body) != "12345" ||
						!body.EndOfStream {
						t.Errorf("response body = %v", body)
					}
				default:
					t.Errorf("unexpected call %d", n)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				response := "{}"
				if expected != nil {
					ordinary := map[string][]string{}
					for _, h := range headers.GetHeaders().GetHeaders() {
						if !strings.HasPrefix(h.Key, ":") {
							ordinary[h.Key] = append(ordinary[h.Key], string(h.RawValue))
						}
					}
					if !reflect.DeepEqual(ordinary, expected) {
						t.Errorf("%s ordinary headers = %v, want %v", name, ordinary, expected)
					}
					response = `{"response":{"header_mutation":{"set_headers":[{"header":{"key":"x-scanned","raw_value":"eWVz"}}]}}}`
				}
				w.Header().Set("Content-Type", "application/json")
				if _, err := fmt.Fprintf(w, `{"%s":%s}`, name, response); err != nil {
					t.Error(err)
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
			if kind == "SecurityProfile" {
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
    match:
    - domains: ["*"]
    actions:
      httpCallout:
        provider: {name: scanner}
        request:
          headers: {enabled: true, filter: {allowList: [x-id]}}
          body: {enabled: true, maxBytes: 3}
        response:
          headers: {enabled: true, filter: {denyList: [set-cookie]}}
          body: {enabled: true, maxBytes: 5}
`, kind, namespace))
			v := h.Run(
				t,
				enginetest.NewRequest("POST", "api.example.com", "/").
					Workload("test-ns", "sandbox", nil).
					Header("X-Id", "first").
					Header("x-id", "").
					Header("x-id", "123").
					Header("authorization", "secret").
					Body([]byte("abc")).
					ResponseHeaders(200).
					ResponseHeader("set-cookie", "secret").
					ResponseHeader("www-authenticate", "Basic").
					ResponseHeader("WWW-Authenticate", "Bearer").
					ResponseBody([]byte("12345")),
			)
			v.RequireHeader(t, "x-scanned", "yes")
			v.RequireResponseHeader(t, "x-scanned", "yes")
			if calls.Load() != 4 {
				t.Fatalf("calls=%d", calls.Load())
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
			if strategy == "Block" {
				v.RequireBlocked(t, http.StatusInternalServerError)
			} else {
				v.RequireBypassed(t)
			}
		})
	}
}
