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
package httpcallout

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestInvocationMarshalsRequestContract(t *testing.T) {
	invocation := Invocation{
		Subject: SubjectContext{
			Workload: &WorkloadContext{
				Namespace: "default",
				Name:      "agent-0",
				Labels:    map[string]string{"app": "agent"},
			},
			Sandbox: &SandboxContext{UID: "kruise:sbx"},
		},
		Source: SourceContext{Address: "10.0.0.8"},
		Request: &HTTPRequest{
			Method:    "POST",
			Scheme:    "https",
			Authority: "api.example.com:8443",
			Path:      "/v1/run?debug=true",
			Headers:   map[string][]string{"content-type": {"application/json"}, "x-request-id": {"req-123"}},
			Body:      new(Body(`{"input":"hi"}`)),
		},
	}

	got := marshalJSONObject(t, invocation)
	want := unmarshalJSONObject(t, `{
		"subject":{
			"workload":{"namespace":"default","name":"agent-0","labels":{"app":"agent"}},
			"sandbox":{"uid":"kruise:sbx"}
		},
		"source":{"address":"10.0.0.8"},
		"request":{
			"method":"POST",
			"scheme":"https",
			"authority":"api.example.com:8443",
			"path":"/v1/run?debug=true",
			"headers":{"content-type":["application/json"],"x-request-id":["req-123"]},
			"bodyBase64":"eyJpbnB1dCI6ImhpIn0="
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled invocation = %#v, want %#v", got, want)
	}
}

func TestInvocationMarshalsRequestMetadataOnly(t *testing.T) {
	got := marshalJSONObject(t, Invocation{
		Request: &HTTPRequest{Method: "GET", Scheme: "https", Authority: "example.com", Path: "/"},
	})
	want := unmarshalJSONObject(t, `{"method":"GET","scheme":"https","authority":"example.com","path":"/"}`)
	if !reflect.DeepEqual(got["request"], want) {
		t.Errorf("request = %#v, want %#v", got["request"], want)
	}
}

func TestInvocationMarshalsResponseMetadataOnly(t *testing.T) {
	got := marshalJSONObject(t, Invocation{
		Response: &HTTPResponse{StatusCode: 503},
	})
	want := unmarshalJSONObject(t, `{"statusCode":503}`)
	if !reflect.DeepEqual(got["response"], want) {
		t.Errorf("response = %#v, want %#v", got["response"], want)
	}
}

func TestInvocationMarshalsResponseContract(t *testing.T) {
	got := marshalJSONObject(t, Invocation{
		Subject: SubjectContext{Sandbox: &SandboxContext{UID: "kruise:sbx"}},
		Source:  SourceContext{Address: "10.0.0.8"},
		Response: &HTTPResponse{
			StatusCode: 200,
			Headers:    map[string][]string{"content-type": {"text/plain"}},
			Body:       new(Body("hello")),
		},
	})
	want := unmarshalJSONObject(t, `{
		"subject":{"sandbox":{"uid":"kruise:sbx"}},"source":{"address":"10.0.0.8"},
		"response":{"statusCode":200,"headers":{"content-type":["text/plain"]},"bodyBase64":"aGVsbG8="}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled invocation = %#v, want %#v", got, want)
	}
}

// TestInvocationBodyPresenceIsThreeStatedOnTheWire pins that the pointer carries
// a distinction JSON cannot otherwise express. A scanner reading "collected and
// empty" as "never collected" — or the reverse — would be reasoning about a
// message it never saw, so the two must not render alike in either direction.
func TestInvocationBodyPresenceIsThreeStatedOnTheWire(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		collected := marshalJSONObject(t, Invocation{
			Request: &HTTPRequest{Body: new(Body(""))},
		})["request"].(map[string]any)
		notCollected := marshalJSONObject(t, Invocation{
			Request: &HTTPRequest{},
		})["request"].(map[string]any)

		body, found := collected["bodyBase64"]
		if !found {
			t.Error("a collected empty body was omitted from the document")
		} else if body != "" {
			t.Errorf("collected body = %#v, want a present empty string", body)
		}
		if _, found := notCollected["bodyBase64"]; found {
			t.Errorf("an uncollected body rendered as %#v, want the key absent", notCollected["bodyBase64"])
		}
	})

	t.Run("response", func(t *testing.T) {
		collected := marshalJSONObject(t, Invocation{
			Response: &HTTPResponse{StatusCode: 200, Body: new(Body(""))},
		})["response"].(map[string]any)
		notCollected := marshalJSONObject(t, Invocation{
			Response: &HTTPResponse{StatusCode: 200},
		})["response"].(map[string]any)

		body, found := collected["bodyBase64"]
		if !found {
			t.Error("a collected empty response body was omitted from the document")
		} else if body != "" {
			t.Errorf("collected response body = %#v, want a present empty string", body)
		}
		if _, found := notCollected["bodyBase64"]; found {
			t.Errorf("an uncollected response body rendered as %#v, want the key absent", notCollected["bodyBase64"])
		}
	})
}

func TestInvocationValidateAcceptsEitherDirection(t *testing.T) {
	tests := []Invocation{
		{
			Request: &HTTPRequest{Body: new(Body("request"))},
		},
		{
			// An empty request body is a present body, not an absent one.
			Request: &HTTPRequest{Body: new(Body(""))},
		},
		{
			// No body at all is legal too, now that collection is opt-in per
			// phase. Whether EPE should have attached one is the config's
			// business, not this contract's.
			Request: &HTTPRequest{},
		},
		{
			// The same third state on the response side.
			Response: &HTTPResponse{StatusCode: 200},
		},
		{
			Response: &HTTPResponse{StatusCode: 200, Headers: map[string][]string{}, Body: new(Body("response"))},
		},
		{
			// Hidden response headers are the default, so a nil map is a valid
			// invocation rather than an incomplete one.
			Response: &HTTPResponse{StatusCode: 200, Body: new(Body("response"))},
		},
	}
	for _, invocation := range tests {
		if err := invocation.Validate(); err != nil {
			t.Errorf("Validate(%s): %v", invocation.Phase(), err)
		}
	}
}

func TestInvocationValidateRequiresOneMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		inv  Invocation
		want string
	}{
		{"missing message", Invocation{}, "exactly one"},
		{"both messages", Invocation{Request: &HTTPRequest{}, Response: &HTTPResponse{}}, "exactly one"},
		{
			name: "missing sandbox UID",
			inv: Invocation{
				Request: &HTTPRequest{},
				Subject: SubjectContext{Sandbox: &SandboxContext{}},
			},
			want: "subject.sandbox.uid",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.inv.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestDecisionMarshalsRequestContinueContract(t *testing.T) {
	body := Body(`{"input":"rewritten"}`)
	value := "true"
	decision := Decision{
		Action: ActionContinue,
		Request: &RequestMutation{
			Headers: []HeaderMutation{{
				Operation: HeaderSet,
				Name:      "x-reviewed",
				Value:     &value,
			}},
			Body: &body,
		},
	}

	got := marshalJSONObject(t, decision)
	want := unmarshalJSONObject(t, `{
		"action":"continue",
		"request":{
			"headers":[
				{"operation":"set","name":"x-reviewed","value":"true"}
			],
			"bodyBase64":"eyJpbnB1dCI6InJld3JpdHRlbiJ9"
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled decision = %#v, want %#v", got, want)
	}
}

func TestDecisionMarshalsRequestRespondContract(t *testing.T) {
	status := 403
	contentType := "application/json"
	body := Body(`{"error":"denied"}`)
	got := marshalJSONObject(t, Decision{
		Action: ActionRespond,
		Response: &ResponseMutation{
			StatusCode: &status,
			Headers: []HeaderMutation{{
				Operation: HeaderSet,
				Name:      "content-type",
				Value:     &contentType,
			}},
			Body: &body,
		},
	})
	want := unmarshalJSONObject(t, `{
		"action":"respond",
		"response":{
			"statusCode":403,
			"headers":[
				{"operation":"set","name":"content-type","value":"application/json"}
			],
			"bodyBase64":"eyJlcnJvciI6ImRlbmllZCJ9"
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled decision = %#v, want %#v", got, want)
	}
}

func TestDecisionOmitsEmptyReason(t *testing.T) {
	status := 403
	withReason := marshalJSONObject(t, Decision{
		Action:   ActionRespond,
		Reason:   "secret detected",
		Response: &ResponseMutation{StatusCode: &status},
	})
	if withReason["reason"] != "secret detected" {
		t.Fatalf("reason = %#v, want it serialized", withReason["reason"])
	}

	withoutReason := marshalJSONObject(t, Decision{
		Action:   ActionRespond,
		Response: &ResponseMutation{StatusCode: &status},
	})
	if _, found := withoutReason["reason"]; found {
		t.Fatal("empty reason was serialized instead of omitted")
	}
}

func TestDecisionDistinguishesOmittedAndEmptyBody(t *testing.T) {
	omitted := marshalJSONObject(t, Decision{
		Action:  ActionContinue,
		Request: &RequestMutation{},
	})
	if _, found := omitted["request"].(map[string]any)["bodyBase64"]; found {
		t.Fatal("nil body was serialized instead of meaning unchanged")
	}

	empty := Body("")
	cleared := marshalJSONObject(t, Decision{
		Action:  ActionContinue,
		Request: &RequestMutation{Body: &empty},
	})
	body, found := cleared["request"].(map[string]any)["bodyBase64"]
	if !found || body != "" {
		t.Fatalf("explicit empty body = (%#v, %v), want present empty string", body, found)
	}
}

func TestDecisionRequiresAction(t *testing.T) {
	for _, phase := range []Phase{PhaseRequest, PhaseResponse} {
		if err := (Decision{}).Validate(phase); err == nil {
			t.Errorf("%s decision accepted without action", phase)
		}
	}
}

func TestDecisionValidateAcceptsPhaseContracts(t *testing.T) {
	headerValue := "value"
	status := 201
	empty := Body("")
	tests := []struct {
		name     string
		phase    Phase
		decision Decision
	}{
		{
			name:  "request no-op",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
			},
		},
		{
			name:  "request mutation",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{
					Headers: []HeaderMutation{
						{Operation: HeaderSet, Name: "x-a", Value: &headerValue},
						{Operation: HeaderAppend, Name: "x-a", Value: new("")},
						{Operation: HeaderRemove, Name: "x-b"},
					},
					Body: &empty,
				},
			},
		},
		{
			name:  "request mutation removing a framing header",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{
					{Operation: HeaderRemove, Name: "Content-Length"},
					{Operation: HeaderRemove, Name: "transfer-encoding"},
				}},
			},
		},
		{
			name:  "response mutation setting set-cookie",
			phase: PhaseResponse,
			decision: Decision{
				Action: ActionContinue,
				Response: &ResponseMutation{Headers: []HeaderMutation{
					{Operation: HeaderSet, Name: "Set-Cookie", Value: &headerValue},
				}},
			},
		},
		{
			name:  "request respond",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "request respond with reason",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   "secret detected in prompt",
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response respond",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionRespond,
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response respond with non-ascii reason",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   "检测到 泄露 secret",
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "reason at the byte cap",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   strings.Repeat("a", 256),
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response respond with empty reason",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   "",
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response no-op",
			phase: PhaseResponse,
			decision: Decision{
				Action: ActionContinue,
			},
		},
		{
			name:  "response mutation",
			phase: PhaseResponse,
			decision: Decision{
				Action: ActionContinue,
				Response: &ResponseMutation{
					StatusCode: &status,
					Headers:    []HeaderMutation{{Operation: HeaderSet, Name: "x-reviewed", Value: &headerValue}},
					Body:       &empty,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.decision.Validate(tc.phase); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

func TestDecisionValidateRejectsInvalidContract(t *testing.T) {
	value := "value"
	statusOK := 200
	statusLow := 199
	statusHigh := 600
	nonUTF8 := string([]byte{0xff})
	invalidHeaderValue := "safe\r\nx-injected: value"

	tests := []struct {
		name     string
		phase    Phase
		decision Decision
		wantErr  string
	}{
		{
			name:     "unknown phase",
			phase:    Phase("trailers"),
			decision: Decision{Action: ActionContinue},
			wantErr:  "phase",
		},
		{
			name:     "unknown action",
			phase:    PhaseRequest,
			decision: Decision{Action: Action("allow")},
			wantErr:  "action",
		},
		{
			name:  "response object on request continue",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Response: &ResponseMutation{
					StatusCode: &statusOK,
				},
			},
			wantErr: "response",
		},
		{
			name:  "request object on response continue",
			phase: PhaseResponse,
			decision: Decision{
				Action:  ActionContinue,
				Request: &RequestMutation{},
			},
			wantErr: "request",
		},
		{
			name:     "respond without response",
			phase:    PhaseRequest,
			decision: Decision{Action: ActionRespond},
			wantErr:  "response",
		},
		{
			name:     "response-phase respond without response",
			phase:    PhaseResponse,
			decision: Decision{Action: ActionRespond},
			wantErr:  "response",
		},
		{
			name:  "respond without status",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Response: &ResponseMutation{},
			},
			wantErr: "status",
		},
		{
			name:  "response-phase respond without status",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionRespond,
				Response: &ResponseMutation{},
			},
			wantErr: "status",
		},
		{
			name:  "respond with request mutation",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Request:  &RequestMutation{},
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "request",
		},
		{
			name:  "response-phase respond with request mutation",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionRespond,
				Request:  &RequestMutation{},
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "request",
		},
		{
			name:  "request-phase continue with reason",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Reason: "just so you know",
			},
			wantErr: "reason",
		},
		{
			name:  "response-phase continue with reason",
			phase: PhaseResponse,
			decision: Decision{
				Action: ActionContinue,
				Reason: "just so you know",
			},
			wantErr: "reason",
		},
		{
			name:  "reason over the byte cap",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   strings.Repeat("a", 257),
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "reason",
		},
		{
			name:  "reason with a control byte",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   "blocked\nby policy",
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "control",
		},
		{
			name:  "reason with delete",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   "blocked\x7fby policy",
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "control",
		},
		{
			name:  "reason not valid utf8",
			phase: PhaseRequest,
			decision: Decision{
				Action:   ActionRespond,
				Reason:   nonUTF8,
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "utf-8",
		},
		{
			name:  "status below final response range",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionContinue,
				Response: &ResponseMutation{StatusCode: &statusLow},
			},
			wantErr: "status",
		},
		{
			name:  "status above response range",
			phase: PhaseResponse,
			decision: Decision{
				Action:   ActionContinue,
				Response: &ResponseMutation{StatusCode: &statusHigh},
			},
			wantErr: "status",
		},
		{
			name:  "invalid header name",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderSet,
					Name:      "bad header",
					Value:     &value,
				}}},
			},
			wantErr: "invalid name",
		},
		{
			name:  "pseudo header",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderSet,
					Name:      ":path",
					Value:     &value,
				}}},
			},
			wantErr: "invalid name",
		},
		{
			name:  "host header",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderSet,
					Name:      "Host",
					Value:     &value,
				}}},
			},
			wantErr: "host",
		},
		{
			name:  "unknown header operation",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderOperation("replace"),
					Name:      "x-a",
					Value:     &value,
				}}},
			},
			wantErr: "operation",
		},
		{
			name:  "set without value",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderSet,
					Name:      "x-a",
				}}},
			},
			wantErr: "value",
		},
		{
			name:  "remove with value",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderRemove,
					Name:      "x-a",
					Value:     &value,
				}}},
			},
			wantErr: "value",
		},
		{
			name:  "invalid header value",
			phase: PhaseRequest,
			decision: Decision{
				Action: ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderSet,
					Name:      "x-a",
					Value:     &invalidHeaderValue,
				}}},
			},
			wantErr: "header value",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.decision.Validate(tc.phase)
			if err == nil ||
				!strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Fatalf("Validate error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestDecisionValidateRejectsForbiddenHeaderNames covers the shared name policy
// a remote callout must obey, mirroring what headermutation enforces locally.
func TestDecisionValidateRejectsForbiddenHeaderNames(t *testing.T) {
	value := "value"
	for _, tc := range []struct {
		name      string
		operation HeaderOperation
		header    string
		wantErr   string
	}{
		{name: "x-envoy set", operation: HeaderSet, header: "X-Envoy-Foo", wantErr: "reserved by envoy"},
		{name: "x-envoy append", operation: HeaderAppend, header: "x-envoy-bar", wantErr: "reserved by envoy"},
		{name: "x-envoy remove", operation: HeaderRemove, header: "X-Envoy", wantErr: "reserved by envoy"},
		{name: "x-envoy no hyphen remove", operation: HeaderRemove, header: "x-envoyer", wantErr: "reserved by envoy"},
		{name: "connection set", operation: HeaderSet, header: "Connection", wantErr: "connection-scoped"},
		{name: "keep-alive append", operation: HeaderAppend, header: "Keep-Alive", wantErr: "connection-scoped"},
		{name: "proxy-connection remove", operation: HeaderRemove, header: "proxy-connection", wantErr: "connection-scoped"},
		{name: "upgrade remove", operation: HeaderRemove, header: "Upgrade", wantErr: "connection-scoped"},
		{name: "te remove", operation: HeaderRemove, header: "TE", wantErr: "connection-scoped"},
		{name: "trailer remove", operation: HeaderRemove, header: "Trailer", wantErr: "connection-scoped"},
		{name: "proxy-authenticate remove", operation: HeaderRemove, header: "Proxy-Authenticate", wantErr: "connection-scoped"},
		{name: "content-encoding remove", operation: HeaderRemove, header: "Content-Encoding", wantErr: "connection-scoped"},
		{name: "content-length set", operation: HeaderSet, header: "Content-Length", wantErr: "message framing"},
		{name: "content-length append", operation: HeaderAppend, header: "content-length", wantErr: "message framing"},
		{name: "transfer-encoding set", operation: HeaderSet, header: "Transfer-Encoding", wantErr: "message framing"},
		{name: "transfer-encoding append", operation: HeaderAppend, header: "transfer-encoding", wantErr: "message framing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutation := HeaderMutation{Operation: tc.operation, Name: tc.header}
			if tc.operation != HeaderRemove {
				mutation.Value = &value
			}
			decision := Decision{
				Action:  ActionContinue,
				Request: &RequestMutation{Headers: []HeaderMutation{mutation}},
			}
			err := decision.Validate(PhaseRequest)
			if err == nil {
				t.Fatal("Validate succeeded, want an error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.wantErr)
			}
			if !strings.Contains(err.Error(), "header mutation 0") {
				t.Errorf("error = %q, want it to name the offending index", err.Error())
			}
		})
	}
}

// A respond decision is rendered as an ext_proc ImmediateResponse, and Envoy
// applies those header mutations while the local reply holds only :status, which
// is itself unremovable; content-type and content-length arrive afterwards. A
// removal there can never reach a header, so it is rejected rather than accepted
// and silently ignored. A response-phase continue mutates the real upstream
// response, where removal works — that is the discriminator below.
func TestDecisionValidateRejectsRemovalsOnLocalResponses(t *testing.T) {
	status := 403
	removal := HeaderMutation{Operation: HeaderRemove, Name: "x-upstream"}

	for _, tc := range []struct {
		name  string
		phase Phase
	}{
		{name: "request-phase respond", phase: PhaseRequest},
		{name: "response-phase respond", phase: PhaseResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision := Decision{
				Action:   ActionRespond,
				Response: &ResponseMutation{StatusCode: &status, Headers: []HeaderMutation{removal}},
			}
			err := decision.Validate(tc.phase)
			if err == nil {
				t.Fatal("Validate succeeded, want an error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), "local response") {
				t.Errorf("error = %q, want it to say the removal cannot reach a local response", err.Error())
			}
			if !strings.Contains(err.Error(), "header mutation 0") {
				t.Errorf("error = %q, want it to name the offending index", err.Error())
			}
		})
	}

	t.Run("response-phase continue keeps removals", func(t *testing.T) {
		decision := Decision{
			Action:   ActionContinue,
			Response: &ResponseMutation{Headers: []HeaderMutation{removal}},
		}
		if err := decision.Validate(PhaseResponse); err != nil {
			t.Fatalf("Validate on an upstream response removal = %v, want nil", err)
		}
	})
}

func marshalJSONObject(t *testing.T, value any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return unmarshalJSONObject(t, string(raw))
}

func unmarshalJSONObject(t *testing.T, raw string) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	return value
}
