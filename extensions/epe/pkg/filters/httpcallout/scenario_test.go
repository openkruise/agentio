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
package httpcallout_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
	"github.com/openkruise/agentio/extensions/epe/pkg/inputs"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
)

func newWireHarness(t *testing.T, endpoint, payload string) *enginetest.Harness {
	t.Helper()
	providers := &extensionprovider.Registry{}
	t.Cleanup(providers.Close)
	if err := providers.Apply(&configv1.AgentioConfig{ExtensionProviders: []*configv1.ExtensionProvider{{
		Name: "scanner",
		Provider: &configv1.ExtensionProvider_HttpCallout{HttpCallout: &configv1.HTTPCalloutProvider{
			Url:     endpoint,
			Timeout: "5s",
		}},
	}}}, nil); err != nil {
		t.Fatalf("configure callout provider: %v", err)
	}
	return enginetest.NewSingleFilter(t, enginetest.SingleFilter{
		Definition: httpcallout.NewDefinition(httpcallout.Deps{Client: httpcallout.NewHTTPClient(providers)}),
		Payload:    payload,
		Profile:    inputs.Profile{Name: "outbound", Namespace: "default"},
		Rule:       inputs.Rule{Name: "callout"},
	})
}

func TestScenario_MatchedExchangeEvents(t *testing.T) {
	for _, trailers := range []bool{false, true} {
		t.Run(fmt.Sprintf("trailers=%t", trailers), func(t *testing.T) {
			var events, ids []string
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				var event ext.ProcessingRequest
				if err != nil || protojson.Unmarshal(b, &event) != nil {
					t.Errorf("bad event: %q %v", b, err)
					return
				}
				ids = append(ids, r.Header.Get("x-request-id"))
				identity := event.GetMetadataContext().GetFilterMetadata()["agentio.callout"].GetFields()["subject"].GetStructValue()
				if identity.GetFields()["workload"].GetStructValue().GetFields()["name"].GetStringValue() != "runner-0" {
					t.Errorf("identity=%v", identity)
				}
				var reply string
				switch {
				case event.GetRequestHeaders() != nil:
					events = append(events, "request_headers")
					hdrs := event.GetRequestHeaders()
					gotPath := ""
					for _, h := range hdrs.GetHeaders().GetHeaders() {
						if h.Key == ":path" {
							gotPath = string(h.RawValue)
						}
						if h.Key == "authorization" {
							t.Error("unselected header sent")
						}
					}
					if gotPath != "/scan?tag=a%2Fb&tag=c" || hdrs.EndOfStream {
						t.Errorf("headers=%v", hdrs)
					}
					reply = `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":"x-request-scan","raw_value":"eA=="}}]}}}}`
				case event.GetRequestBody() != nil:
					events = append(events, "request_body")
					body := event.GetRequestBody()
					if !bytes.Equal(body.Body, []byte{0xff, 1}) || body.EndOfStream == trailers {
						t.Errorf("request_body=%v", body)
					}
					reply = `{"request_body":{"response":{"body_mutation":{"body":"AP4="}}}}`
				case event.GetResponseHeaders() != nil:
					events = append(events, "response_headers")
					reply = `{"response_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":":status","raw_value":"MjAx"}}]}}}}`
				case event.GetResponseBody() != nil:
					events = append(events, "response_body")
					if body := event.GetResponseBody(); !bytes.Equal(body.Body, []byte{1, 0xff}) || !body.EndOfStream {
						t.Errorf("response body=%v", body)
					}
					reply = `{"response_body":{"response":{"body_mutation":{"clear_body":true}}}}`
				default:
					t.Errorf("unexpected event: %v", &event)
				}
				if _, err := io.WriteString(w, reply); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(endpoint.Close)
			h := newWireHarness(
				t,
				endpoint.URL,
				`{"provider":"scanner","request":{"body":true},"response":{"body":true}}`,
			)
			for range 2 {
				rb := enginetest.NewRequest("POST", "api.test", "/scan?tag=a%2Fb&tag=c").RequestID("untrusted-id").
					Workload("default", "runner-0", nil).Header("authorization", "private")
				if trailers {
					rb.TrailerFlushedBody([]byte{0xff, 1})
				} else {
					rb.Body([]byte{0xff, 1})
				}
				v := h.Run(t, rb.ResponseHeaders(200).ResponseBody([]byte{1, 0xff}))
				if v.Err != nil {
					t.Fatal(v.Err)
				}
				v.RequireHeader(t, "x-request-scan", "x")
				v.RequireHeader(t, "content-length", "2")
				if !v.RequestBodyChanged || !bytes.Equal(v.RequestBody, []byte{0, 0xfe}) || !v.ResponseBodyChanged ||
					len(v.ResponseBody) != 0 {
					t.Fatalf("mutations: %+v", v)
				}
				if v.ResponseStatus == nil || *v.ResponseStatus != 201 {
					t.Fatalf("response status=%v", v.ResponseStatus)
				}
			}
			want := []string{"request_headers", "request_body", "response_headers", "response_body"}
			if len(events) != 8 || !slices.Equal(events[:4], want) || !slices.Equal(events[4:], want) {
				t.Fatalf("events=%v", events)
			}
			if ids[0] == "" || ids[0] == "untrusted-id" || ids[0] == ids[4] {
				t.Fatalf("IDs=%v", ids)
			}
			for i, id := range ids {
				if id != ids[i/4*4] {
					t.Fatalf("IDs=%v", ids)
				}
			}
		})
	}
}

func TestScenario_EarlyImmediateResponse(t *testing.T) {
	var calls atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if _, err := io.WriteString(
			w,
			`{"immediate_response":{"status":{"code":"Forbidden"},"body":"ZGVuaWVk","details":"blocked_by_scanner"}}`,
		); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(endpoint.Close)
	h := newWireHarness(t, endpoint.URL, `{"provider":"scanner","request":{"body":true},"response":{"body":true}}`)
	v := h.Run(
		t,
		enginetest.NewRequest("POST", "api.test", "/scan").Workload("default", "runner", nil).StreamingHeaders(),
	)
	v.RequireBlockedBody(t, 403, "denied")
	if v.ImmediateDetails != "blocked_by_scanner" || calls.Load() != 1 {
		t.Fatal(v.ImmediateDetails, calls.Load())
	}
}

func TestScenario_ResponseOnlyFailureStrategy(t *testing.T) {
	for _, failOpen := range []bool{false, true} {
		t.Run(fmt.Sprint(failOpen), func(t *testing.T) {
			var calls atomic.Int32
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				b, err := io.ReadAll(r.Body)
				var event ext.ProcessingRequest
				if err != nil || protojson.Unmarshal(b, &event) != nil || event.GetResponseHeaders() == nil ||
					!event.GetResponseHeaders().EndOfStream {
					t.Errorf("unexpected body %q", b)
				}
				if _, err := io.WriteString(w, `{"request_headers":{}}`); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(endpoint.Close)
			h := newWireHarness(
				t,
				endpoint.URL,
				fmt.Sprintf(`{"provider":"scanner","response":{"body":true},"failOpen":%t}`, failOpen),
			)
			v := h.Run(
				t,
				enginetest.NewRequest("GET", "api.test", "/").Workload("default", "runner", nil).ResponseHeaders(200),
			)
			if v.Err != nil || calls.Load() != 1 {
				t.Fatal(v.Err, calls.Load())
			}
			if failOpen {
				if v.Kind == enginetest.VerdictBlocked {
					t.Fatalf("unexpected block: %+v", v)
				}
			} else {
				v.RequireBlocked(t, 500)
			}
		})
	}
}
