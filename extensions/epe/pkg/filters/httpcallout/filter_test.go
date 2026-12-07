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
	"context"
	"errors"
	"testing"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/proto"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

type fakeClient struct {
	calls    []*ext.ProcessingRequest
	ids      []string
	response *ext.ProcessingResponse
	err      error
}

func (c *fakeClient) Call(
	_ context.Context,
	_ string,
	id string,
	event *ext.ProcessingRequest,
) (*ext.ProcessingResponse, error) {
	c.calls = append(c.calls, event)
	c.ids = append(c.ids, id)
	return c.response, c.err
}

func newFilter(t *testing.T, cfg Config, c Client) filter.Filter {
	t.Helper()
	cfg.Provider = "scanner"
	eff, err := cfg.Effective()
	if err != nil {
		t.Fatal(err)
	}
	return NewDescriptor(Deps{Client: c}).New(filter.RuleConfig[Config]{Cfg: eff})
}
func TestDescriptorDeclaresEveryPhase(t *testing.T) {
	d := NewDescriptor(Deps{Client: &fakeClient{}})
	if d.Name != FilterName {
		t.Errorf("name = %q, want %q", d.Name, FilterName)
	}
	want := filter.PhaseRequestHeaders | filter.PhaseRequestBody |
		filter.PhaseResponseHeaders | filter.PhaseResponseBody
	if d.Phases != want {
		t.Errorf("phases = %08b, want %08b", d.Phases, want)
	}
	// Build enforces the header/body implications; going through Define proves
	// the descriptor is actually registrable.
	if _, err := filter.Build(NewDefinition(Deps{Client: &fakeClient{}})); err != nil {
		t.Fatalf("Build: %v", err)
	}
}

// TestDescriptorFailurePolicyIsInverted pins the polarity: FailOpen is the
// explicit opt-out, so the default zero value must fail closed.
func TestDescriptorFailurePolicyIsInverted(t *testing.T) {
	d := NewDescriptor(Deps{Client: &fakeClient{}})
	if d.OnError == nil {
		t.Fatal("descriptor declared no OnError, which would default to FailClosed by accident rather than on purpose")
	}
	if got := d.OnError(Config{Request: &PhaseConfig{Body: true}}); got != filter.FailClosed {
		t.Errorf("OnError(default) = %v, want FailClosed", got)
	}
	if got := d.OnError(Config{Request: &PhaseConfig{Body: true}, FailOpen: true}); got != filter.FailOpen {
		t.Errorf("OnError(FailOpen) = %v, want FailOpen", got)
	}
}

// TestDescriptorSubscribesOnlyWhenTheResponsePhaseIsEnabled is the phase-
// subscription bite: without SubscribesOf the response walk skips the pair
// entirely and the whole response half is dead code, and returning a non-zero
// phase for a request-only config makes those requests pay ResponseHeaderMode
// SEND for nothing.
func TestDescriptorSubscribesOnlyWhenTheResponsePhaseIsEnabled(t *testing.T) {
	d := NewDescriptor(Deps{Client: &fakeClient{}})
	if d.SubscribesOf == nil {
		t.Fatal("descriptor declared no SubscribesOf, so the response walk would never dispatch it")
	}
	if got := d.SubscribesOf(Config{Request: &PhaseConfig{Body: true}}); got != 0 {
		t.Errorf("SubscribesOf(request only) = %08b, want 0", got)
	}
	if got := d.SubscribesOf(Config{Response: &PhaseConfig{Body: true}}); got != filter.PhaseResponseHeaders {
		t.Errorf("SubscribesOf(response) = %08b, want PhaseResponseHeaders", got)
	}
	// A bodyless response phase still runs in the response-headers phase, so the
	// subscription is about the phase existing, not about buffering.
	if got := d.SubscribesOf(Config{Response: &PhaseConfig{}}); got != filter.PhaseResponseHeaders {
		t.Errorf("SubscribesOf(bodyless response) = %08b, want PhaseResponseHeaders", got)
	}
	if got := d.SubscribesOf(
		Config{Request: &PhaseConfig{Body: true}, Response: &PhaseConfig{Body: true}},
	); got != filter.PhaseResponseHeaders {
		t.Errorf("SubscribesOf(both) = %08b, want PhaseResponseHeaders", got)
	}
}

func TestHeaderEventControlsBodyCollection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response bool
		body     bool
		eos      bool
		connect  bool
		want     filter.ActionKind
		calls    int
	}{
		{"request only", false, false, false, false, filter.KindContinue, 1},
		{"response only", true, false, false, false, filter.KindContinue, 1},
		{"request body", false, true, false, false, filter.KindNeedBody, 1},
		{"response body", true, true, false, false, filter.KindNeedBody, 1},
		{"bodyless request", false, true, true, false, filter.KindContinue, 1},
		{"bodyless response", true, true, true, false, filter.KindContinue, 1},
		{"connect request body", false, true, true, true, filter.KindNeedBody, 0},
		{"connect response body", true, true, true, true, filter.KindNeedBody, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			phase := &PhaseConfig{Body: tc.body}
			cfg := Config{Request: phase, Response: phase}
			st := testStream()
			st.Request.EndOfStream, st.Response.EndOfStream = tc.eos, tc.eos
			if tc.connect {
				st.Request.Method = "CONNECT"
			}
			client := &fakeClient{}
			f := newFilter(t, cfg, client)
			run := f.OnRequestHeaders
			if tc.response {
				run = f.OnResponseHeaders
				client.response = decodeReply(t, `{"response_headers":{}}`)
			} else {
				client.response = decodeReply(t, `{"request_headers":{}}`)
			}
			act, err := run(t.Context(), st)
			if err != nil || act.Kind() != tc.want || len(client.calls) != tc.calls {
				t.Fatalf("kind=%v calls=%d err=%v", act.Kind(), len(client.calls), err)
			}
			if tc.calls != 0 {
				e := client.calls[0]
				h := e.GetRequestHeaders()
				if tc.response {
					h = e.GetResponseHeaders()
				}
				if h == nil || h.EndOfStream != tc.eos || e.MetadataContext == nil || client.ids[0] == "" {
					t.Fatalf("event=%v ids=%v", e, client.ids)
				}
			}
		})
	}
}

func TestBodyEventLimitsAndGuards(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      filter.Body
		wantError bool
	}{
		{"exact", filter.Body{Bytes: []byte{0xff, 0}, Complete: true, EndOfStream: true}, false},
		{"empty", filter.Body{Complete: true}, false},
		{"partial", filter.Body{Bytes: []byte{1}}, true},
		{"oversize", filter.Body{Bytes: []byte{1, 2, 3}, Complete: true}, true},
	} {
		for _, direction := range []string{"request", "response"} {
			t.Run(tc.name+"/"+direction, func(t *testing.T) {
				cfg := Config{
					Request:      &PhaseConfig{Body: true},
					Response:     &PhaseConfig{Body: true, MaxBodyBytes: 2},
					MaxBodyBytes: 2,
				}
				client := &fakeClient{response: decodeReply(t, `{"`+direction+`_body":{}}`)}
				st := testStream()
				f := newFilter(t, cfg, client)
				run := f.OnRequestBody
				if direction == "response" {
					run = f.OnResponseBody
				}
				act, err := run(t.Context(), st, tc.body)
				if (err != nil) != tc.wantError {
					t.Fatalf("err=%v", err)
				}
				if tc.wantError {
					if len(client.calls) != 0 {
						t.Fatalf("unexpected calls %d", len(client.calls))
					}
					return
				}
				if act.Kind() != filter.KindContinue || len(client.calls) != 1 {
					t.Fatal(act, client.calls)
				}
				event := client.calls[0]
				data := event.GetRequestBody()
				if direction == "response" {
					data = event.GetResponseBody()
				}
				if !proto.Equal(data, &ext.HttpBody{Body: tc.body.Bytes, EndOfStream: tc.body.EndOfStream}) {
					t.Fatal(data)
				}
			})
		}
	}
	st := testStream()
	c := &fakeClient{}
	f := newFilter(t, Config{Response: &PhaseConfig{}}, c)
	if _, err := f.OnRequestHeaders(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := f.OnRequestBody(t.Context(), st, filter.Body{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.OnResponseBody(t.Context(), st, filter.Body{}); err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 0 {
		t.Fatalf("unexpected calls: %v", c.calls)
	}
}

func TestFilterPropagatesEndpointErrors(t *testing.T) {
	failure := errors.New("provider unavailable")
	f := newFilter(t, Config{Request: &PhaseConfig{Body: true}}, &fakeClient{err: failure})
	if _, err := f.OnRequestHeaders(t.Context(), testStream()); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	f = newFilter(t, Config{Request: &PhaseConfig{}}, nil)
	if _, err := f.OnRequestHeaders(t.Context(), testStream()); err == nil {
		t.Fatal("missing client accepted")
	}
}
