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

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

func TestInvocationMarshalsRequestContract(t *testing.T) {
	invocation := Invocation{
		Version: ProtocolVersion,
		Phase:   PhaseRequest,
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
			Body:      new(`{"input":"hi"}`),
		},
	}

	got := marshalJSONObject(t, invocation)
	want := unmarshalJSONObject(t, `{
		"version":"0.1",
		"phase":"request",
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
			"body":"{\"input\":\"hi\"}"
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled invocation = %#v, want %#v", got, want)
	}
}

func TestInvocationMarshalsRequestMetadataOnly(t *testing.T) {
	got := marshalJSONObject(t, Invocation{
		Version: ProtocolVersion,
		Phase:   PhaseRequest,
		Request: &HTTPRequest{Method: "GET", Scheme: "https", Authority: "example.com", Path: "/"},
	})
	want := unmarshalJSONObject(t, `{"method":"GET","scheme":"https","authority":"example.com","path":"/"}`)
	if !reflect.DeepEqual(got["request"], want) {
		t.Errorf("request = %#v, want %#v", got["request"], want)
	}
}

func TestInvocationMarshalsResponseMetadataOnly(t *testing.T) {
	got := marshalJSONObject(t, Invocation{
		Version:  ProtocolVersion,
		Phase:    PhaseResponse,
		Response: &HTTPResponse{StatusCode: 503},
	})
	want := unmarshalJSONObject(t, `{"statusCode":503}`)
	if !reflect.DeepEqual(got["response"], want) {
		t.Errorf("response = %#v, want %#v", got["response"], want)
	}
}

func TestInvocationMarshalsResponseContract(t *testing.T) {
	got := marshalJSONObject(t, Invocation{
		Version: ProtocolVersion,
		Phase:   PhaseResponse,
		Subject: SubjectContext{Sandbox: &SandboxContext{UID: "kruise:sbx"}},
		Source:  SourceContext{Address: "10.0.0.8"},
		Response: &HTTPResponse{
			StatusCode: 200,
			Headers:    map[string][]string{"content-type": {"text/plain"}},
			Body:       new("hello"),
		},
	})
	want := unmarshalJSONObject(t, `{
		"version":"0.1","phase":"response",
		"subject":{"sandbox":{"uid":"kruise:sbx"}},"source":{"address":"10.0.0.8"},
		"response":{"statusCode":200,"headers":{"content-type":["text/plain"]},"body":"hello"}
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
			Version: ProtocolVersion,
			Phase:   PhaseRequest,
			Request: &HTTPRequest{Body: stringPointer("")},
		})["request"].(map[string]any)
		notCollected := marshalJSONObject(t, Invocation{
			Version: ProtocolVersion,
			Phase:   PhaseRequest,
			Request: &HTTPRequest{},
		})["request"].(map[string]any)

		body, found := collected["body"]
		if !found {
			t.Error("a collected empty body was omitted from the document")
		} else if body != "" {
			t.Errorf("collected body = %#v, want a present empty string", body)
		}
		if _, found := notCollected["body"]; found {
			t.Errorf("an uncollected body rendered as %#v, want the key absent", notCollected["body"])
		}
	})

	t.Run("response", func(t *testing.T) {
		collected := marshalJSONObject(t, Invocation{
			Version:  ProtocolVersion,
			Phase:    PhaseResponse,
			Response: &HTTPResponse{StatusCode: 200, Body: stringPointer("")},
		})["response"].(map[string]any)
		notCollected := marshalJSONObject(t, Invocation{
			Version:  ProtocolVersion,
			Phase:    PhaseResponse,
			Response: &HTTPResponse{StatusCode: 200},
		})["response"].(map[string]any)

		body, found := collected["body"]
		if !found {
			t.Error("a collected empty response body was omitted from the document")
		} else if body != "" {
			t.Errorf("collected response body = %#v, want a present empty string", body)
		}
		if _, found := notCollected["body"]; found {
			t.Errorf("an uncollected response body rendered as %#v, want the key absent", notCollected["body"])
		}
	})
}

func TestInvocationValidateAcceptsPhaseShapes(t *testing.T) {
	tests := []Invocation{
		{
			Version: ProtocolVersion,
			Phase:   PhaseRequest,
			Request: &HTTPRequest{Body: stringPointer("request")},
		},
		{
			// An empty request body is a present body, not an absent one.
			Version: ProtocolVersion,
			Phase:   PhaseRequest,
			Request: &HTTPRequest{Body: stringPointer("")},
		},
		{
			// No body at all is legal too, now that collection is opt-in per
			// phase. Whether EPE should have attached one is the config's
			// business, not this contract's.
			Version: ProtocolVersion,
			Phase:   PhaseRequest,
			Request: &HTTPRequest{},
		},
		{
			// The same third state on the response side.
			Version:  ProtocolVersion,
			Phase:    PhaseResponse,
			Response: &HTTPResponse{StatusCode: 200},
		},
		{
			Version:  ProtocolVersion,
			Phase:    PhaseResponse,
			Response: &HTTPResponse{StatusCode: 200, Headers: map[string][]string{}, Body: stringPointer("response")},
		},
		{
			// Hidden response headers are the default, so a nil map is a valid
			// invocation rather than an incomplete one.
			Version:  ProtocolVersion,
			Phase:    PhaseResponse,
			Response: &HTTPResponse{StatusCode: 200, Body: stringPointer("response")},
		},
	}
	for _, invocation := range tests {
		if err := invocation.Validate(); err != nil {
			t.Errorf("Validate(%s): %v", invocation.Phase, err)
		}
	}
}

func TestInvocationValidateRejectsInvalidContract(t *testing.T) {
	valid := Invocation{
		Version: ProtocolVersion,
		Phase:   PhaseRequest,
		Request: &HTTPRequest{Body: stringPointer("request")},
	}
	tests := []struct {
		name    string
		mutate  func(*Invocation)
		wantErr string
	}{
		{
			name:    "wrong version",
			mutate:  func(i *Invocation) { i.Version = "v2" },
			wantErr: "version",
		},
		{
			name:    "unknown phase",
			mutate:  func(i *Invocation) { i.Phase = Phase("trailers") },
			wantErr: "phase",
		},
		{
			name:    "missing request",
			mutate:  func(i *Invocation) { i.Request = nil },
			wantErr: "request",
		},
		{
			name:    "sandbox without uid",
			mutate:  func(i *Invocation) { i.Subject.Sandbox = &SandboxContext{} },
			wantErr: "subject.sandbox.uid",
		},
		{
			name: "response present in request phase",
			mutate: func(i *Invocation) {
				i.Response = &HTTPResponse{StatusCode: 200, Headers: map[string][]string{}}
			},
			wantErr: "response",
		},
		{
			name: "response missing in response phase",
			mutate: func(i *Invocation) {
				i.Phase = PhaseResponse
				i.Request = nil
			},
			wantErr: "response",
		},
		{
			name: "request present in response phase",
			mutate: func(i *Invocation) {
				i.Phase = PhaseResponse
				i.Request = &HTTPRequest{}
				i.Response = &HTTPResponse{StatusCode: 200}
			},
			wantErr: "contains a request",
		},
		{
			name: "non utf8 request body",
			mutate: func(i *Invocation) {
				i.Request.Body = stringPointer(string([]byte{0xff}))
			},
			wantErr: "utf-8",
		},
		{
			name: "non utf8 response body",
			mutate: func(i *Invocation) {
				i.Phase = PhaseResponse
				i.Request = nil
				i.Response = &HTTPResponse{StatusCode: 200, Headers: map[string][]string{}, Body: stringPointer(string([]byte{0xff}))}
			},
			wantErr: "utf-8",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			invocation := valid
			request := *valid.Request
			invocation.Request = &request
			tc.mutate(&invocation)
			if err := invocation.Validate(); err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Fatalf("Validate error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestDecisionMarshalsRequestContinueContract(t *testing.T) {
	body := `{"input":"rewritten"}`
	value := "true"
	decision := Decision{
		Version: ProtocolVersion,
		Action:  actionPtr(ActionContinue),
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
		"version":"0.1",
		"action":"continue",
		"request":{
			"headers":[
				{"operation":"set","name":"x-reviewed","value":"true"}
			],
			"body":"{\"input\":\"rewritten\"}"
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled decision = %#v, want %#v", got, want)
	}
}

func TestDecisionMarshalsRequestRespondContract(t *testing.T) {
	status := 403
	contentType := "application/json"
	body := `{"error":"denied"}`
	got := marshalJSONObject(t, Decision{
		Version: ProtocolVersion,
		Action:  actionPtr(ActionRespond),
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
		"version":"0.1",
		"action":"respond",
		"response":{
			"statusCode":403,
			"headers":[
				{"operation":"set","name":"content-type","value":"application/json"}
			],
			"body":"{\"error\":\"denied\"}"
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("marshaled decision = %#v, want %#v", got, want)
	}
}

func TestDecisionOmitsEmptyReason(t *testing.T) {
	status := 403
	withReason := marshalJSONObject(t, Decision{
		Version:  ProtocolVersion,
		Action:   actionPtr(ActionRespond),
		Reason:   "secret detected",
		Response: &ResponseMutation{StatusCode: &status},
	})
	if withReason["reason"] != "secret detected" {
		t.Fatalf("reason = %#v, want it serialized", withReason["reason"])
	}

	withoutReason := marshalJSONObject(t, Decision{
		Version:  ProtocolVersion,
		Action:   actionPtr(ActionRespond),
		Response: &ResponseMutation{StatusCode: &status},
	})
	if _, found := withoutReason["reason"]; found {
		t.Fatal("empty reason was serialized instead of omitted")
	}
}

func TestDecisionDistinguishesOmittedAndEmptyBody(t *testing.T) {
	omitted := marshalJSONObject(t, Decision{
		Version: ProtocolVersion,
		Action:  actionPtr(ActionContinue),
		Request: &RequestMutation{},
	})
	if _, found := omitted["request"].(map[string]any)["body"]; found {
		t.Fatal("nil body was serialized instead of meaning unchanged")
	}

	empty := ""
	cleared := marshalJSONObject(t, Decision{
		Version: ProtocolVersion,
		Action:  actionPtr(ActionContinue),
		Request: &RequestMutation{Body: &empty},
	})
	body, found := cleared["request"].(map[string]any)["body"]
	if !found || body != "" {
		t.Fatalf("explicit empty body = (%#v, %v), want present empty string", body, found)
	}
}

func stringPointer(value string) *string { return &value }

// actionPtr spells out an action a decision could also have left absent. Tests
// state it explicitly so the cases that deliberately omit it stand out.
func actionPtr(a Action) *Action { return &a }

// TestDecisionOmittedActionIsAContinue pins a deliberate leniency: the endpoint
// is a third party, so an observing callout may answer without restating the only
// action it ever takes. With the echo gone this is also the minimal-decision
// test — version alone is the whole document, and it must mean continue in
// either phase. The safety of that rests on omission reaching nothing but the
// permissive outcome, so the last two cases matter as much as the first —
// silence must not be able to carry a respond, a deny, or a response mutation
// into a phase that forbids one.
func TestDecisionOmittedActionIsAContinue(t *testing.T) {
	bare := func() Decision {
		return Decision{Version: ProtocolVersion}
	}

	for _, phase := range []Phase{PhaseRequest, PhaseResponse} {
		t.Run(string(phase)+" phase", func(t *testing.T) {
			decision := bare()
			if err := decision.Validate(phase); err != nil {
				t.Fatalf("Validate with no action = %v, want nil", err)
			}
			act, err := decisionAction(phase, decision)
			if err != nil {
				t.Fatalf("decisionAction with no action = %v, want nil", err)
			}
			if act.Kind() != filter.KindContinue {
				t.Errorf("action kind = %v, want continue", act.Kind())
			}
		})
	}

	// The minimal decision is one key, so a version-only document is the whole
	// contract an observing callout has to satisfy.
	t.Run("version is the only key on the wire", func(t *testing.T) {
		got := marshalJSONObject(t, bare())
		want := unmarshalJSONObject(t, `{"version":"0.1"}`)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("marshaled bare decision = %#v, want %#v", got, want)
		}
	})

	t.Run("silence cannot carry a response mutation into the request phase", func(t *testing.T) {
		status := 403
		decision := bare()
		decision.Response = &ResponseMutation{StatusCode: &status}
		if err := decision.Validate(PhaseRequest); err == nil {
			t.Fatal("an actionless decision carried a response mutation into the request phase")
		}
	})

	t.Run("silence cannot carry a request mutation into the response phase", func(t *testing.T) {
		decision := bare()
		decision.Request = &RequestMutation{Body: stringPointer("rewritten")}
		if err := decision.Validate(PhaseResponse); err == nil {
			t.Fatal("an actionless decision carried a request mutation into the response phase")
		}
	})

	t.Run("silence cannot carry a reason", func(t *testing.T) {
		decision := bare()
		decision.Reason = "denied"
		if err := decision.Validate(PhaseRequest); err == nil {
			t.Fatal("an actionless decision carried a reason, which is respond-only")
		}
	})
}

func TestDecisionValidateAcceptsPhaseContracts(t *testing.T) {
	headerValue := "value"
	status := 201
	empty := ""
	tests := []struct {
		name     string
		phase    Phase
		decision Decision
	}{
		{
			name:  "request no-op",
			phase: PhaseRequest,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
			},
		},
		{
			name:  "request mutation",
			phase: PhaseRequest,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Request: &RequestMutation{
					Headers: []HeaderMutation{
						{Operation: HeaderSet, Name: "x-a", Value: &headerValue},
						{Operation: HeaderAppend, Name: "x-a", Value: &empty},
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Response: &ResponseMutation{Headers: []HeaderMutation{
					{Operation: HeaderSet, Name: "Set-Cookie", Value: &headerValue},
				}},
			},
		},
		{
			name:  "request respond",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "request respond with reason",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   "secret detected in prompt",
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response respond",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response respond with non-ascii reason",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   "检测到 泄露 secret",
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "reason at the byte cap",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   strings.Repeat("a", 256),
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response respond with empty reason",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   "",
				Response: &ResponseMutation{StatusCode: &status},
			},
		},
		{
			name:  "response no-op",
			phase: PhaseResponse,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
			},
		},
		{
			name:  "response mutation",
			phase: PhaseResponse,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
			decision: Decision{Version: ProtocolVersion, Action: actionPtr(ActionContinue)},
			wantErr:  "phase",
		},
		{
			name:     "wrong version",
			phase:    PhaseRequest,
			decision: Decision{Version: "v2", Action: actionPtr(ActionContinue)},
			wantErr:  "version",
		},
		{
			name:     "unknown action",
			phase:    PhaseRequest,
			decision: Decision{Version: ProtocolVersion, Action: actionPtr(Action("allow"))},
			wantErr:  "action",
		},
		{
			name:  "response object on request continue",
			phase: PhaseRequest,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Request: &RequestMutation{},
			},
			wantErr: "request",
		},
		{
			name:     "respond without response",
			phase:    PhaseRequest,
			decision: Decision{Version: ProtocolVersion, Action: actionPtr(ActionRespond)},
			wantErr:  "response",
		},
		{
			name:     "response-phase respond without response",
			phase:    PhaseResponse,
			decision: Decision{Version: ProtocolVersion, Action: actionPtr(ActionRespond)},
			wantErr:  "response",
		},
		{
			name:  "respond without status",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Response: &ResponseMutation{},
			},
			wantErr: "status",
		},
		{
			name:  "response-phase respond without status",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Response: &ResponseMutation{},
			},
			wantErr: "status",
		},
		{
			name:  "respond with request mutation",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Request:  &RequestMutation{},
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "request",
		},
		{
			name:  "response-phase respond with request mutation",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Request:  &RequestMutation{},
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "request",
		},
		{
			name:  "request-phase continue with reason",
			phase: PhaseRequest,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Reason:  "just so you know",
			},
			wantErr: "reason",
		},
		{
			name:  "response-phase continue with reason",
			phase: PhaseResponse,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Reason:  "just so you know",
			},
			wantErr: "reason",
		},
		{
			name:  "reason over the byte cap",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   strings.Repeat("a", 257),
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "reason",
		},
		{
			name:  "reason with a control byte",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   "blocked\nby policy",
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "control",
		},
		{
			name:  "reason with delete",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   "blocked\x7fby policy",
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "control",
		},
		{
			name:  "reason not valid utf8",
			phase: PhaseRequest,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
				Reason:   nonUTF8,
				Response: &ResponseMutation{StatusCode: &statusOK},
			},
			wantErr: "utf-8",
		},
		{
			name:  "status below final response range",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionContinue),
				Response: &ResponseMutation{StatusCode: &statusLow},
			},
			wantErr: "status",
		},
		{
			name:  "status above response range",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionContinue),
				Response: &ResponseMutation{StatusCode: &statusHigh},
			},
			wantErr: "status",
		},
		{
			name:  "invalid header name",
			phase: PhaseRequest,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Request: &RequestMutation{Headers: []HeaderMutation{{
					Operation: HeaderSet,
					Name:      "x-a",
					Value:     &invalidHeaderValue,
				}}},
			},
			wantErr: "header value",
		},
		{
			name:  "non utf8 request replacement",
			phase: PhaseRequest,
			decision: Decision{
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
				Request: &RequestMutation{Body: &nonUTF8},
			},
			wantErr: "utf-8",
		},
		{
			name:  "non utf8 response replacement",
			phase: PhaseResponse,
			decision: Decision{
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionContinue),
				Response: &ResponseMutation{Body: &nonUTF8},
			},
			wantErr: "utf-8",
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
				Version: ProtocolVersion,
				Action:  actionPtr(ActionContinue),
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
				Version:  ProtocolVersion,
				Action:   actionPtr(ActionRespond),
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
			Version:  ProtocolVersion,
			Action:   actionPtr(ActionContinue),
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
