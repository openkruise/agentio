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
	"bytes"
	"strings"
	"testing"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// The JSON documents are the same replies a webhook sends over HTTP.
func decodeReply(t *testing.T, raw string) *ext.ProcessingResponse {
	t.Helper()
	reply := new(ext.ProcessingResponse)
	if err := protojson.Unmarshal([]byte(raw), reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func headerEvent(request bool) *ext.ProcessingRequest {
	if request {
		return &ext.ProcessingRequest{
			Request: &ext.ProcessingRequest_RequestHeaders{RequestHeaders: &ext.HttpHeaders{}},
		}
	}
	return &ext.ProcessingRequest{Request: &ext.ProcessingRequest_ResponseHeaders{ResponseHeaders: &ext.HttpHeaders{}}}
}

func TestResponseHeaderMutations(t *testing.T) {
	reply := decodeReply(t, `{"response_headers":{"response":{"header_mutation":{
        "remove_headers":["X-Old"],
        "set_headers":[{"header":{"key":":status","raw_value":"MjAy"}},
                       {"header":{"key":"X-R","raw_value":"MQ=="}},
                       {"header":{"key":"X-R","raw_value":"Mg=="},"append":true}]
    }}}}`)
	got, err := processingAction(headerEvent(false), reply)
	want := filter.Continue(filter.Mutation{
		HeaderOps: []filter.HeaderOp{
			{Kind: filter.HeaderRemove, Name: "x-old"},
			{Kind: filter.HeaderSet, Name: "x-r", Value: "1"},
			{Kind: filter.HeaderAdd, Name: "x-r", Value: "2"},
		},
		StatusCode: new(202),
	})
	if err != nil || !got.Equal(want) {
		t.Fatalf("got %v, error %v", got, err)
	}
}

func TestBodyMutation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mutation string
		want     []byte
	}{
		{"binary", `{"body":"AP8="}`, []byte{0, 255}},
		{"empty", `{"body":""}`, []byte{}},
		{"clear", `{"clear_body":true}`, []byte{}},
		{"unchanged", `{"clear_body":false}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := decodeReply(t, `{"request_body":{"response":{"body_mutation":`+tc.mutation+`}}}`)
			act, err := processingAction(requestBodyEvent(), resp)
			if err != nil || act.Kind() != filter.KindContinue {
				t.Fatal(act, err)
			}
			mutations := act.Mutations()
			if tc.want == nil {
				if len(mutations) != 0 {
					t.Fatal(mutations)
				}
				return
			}
			if len(mutations) != 1 || mutations[0].Body == nil || !bytes.Equal(mutations[0].Body, tc.want) {
				t.Fatalf("body mutations: %v", mutations)
			}
		})
	}
}

func TestImmediateResponseFromAnyEvent(t *testing.T) {
	reply := decodeReply(
		t,
		`{"immediate_response":{"status":{"code":"Forbidden"},"body":"AP8=","details":"blocked","headers":{"set_headers":[{"header":{"key":"X-Note","raw_value":"eA=="}}]}}}`,
	)
	events := []*ext.ProcessingRequest{headerEvent(true), headerEvent(false), requestBodyEvent(),
		{Request: &ext.ProcessingRequest_ResponseBody{ResponseBody: &ext.HttpBody{}}}}
	for _, e := range events {
		got, err := processingAction(e, reply)
		want := filter.Stop(
			filter.Reply{
				Status:    403,
				Body:      []byte{0, 255},
				Details:   "blocked",
				HeaderOps: []filter.HeaderOp{{Kind: filter.HeaderSet, Name: "x-note", Value: "x"}},
			},
		)
		if err != nil || !got.Equal(want) {
			t.Fatal(got, err)
		}
	}
}

func TestUnsupportedProcessingResponses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event *ext.ProcessingRequest
		raw   string
	}{
		{"empty", headerEvent(true), `{}`},
		{"wrong direction", headerEvent(true), `{"response_headers":{}}`},
		{"wrong stage", requestBodyEvent(), `{"request_headers":{}}`},
		{"mode override", headerEvent(true), `{"request_headers":{},"mode_override":{}}`},
		{"response metadata", headerEvent(true), `{"request_headers":{},"dynamic_metadata":{}}`},
		{"trailers", headerEvent(true), `{"request_headers":{"response":{"trailers":{}}}}`},
		{"route", headerEvent(true), `{"request_headers":{"response":{"clear_route_cache":true}}}`},
		{"replace", headerEvent(true), `{"request_headers":{"response":{"status":"CONTINUE_AND_REPLACE"}}}`},
		{"body at headers", headerEvent(true), `{"request_headers":{"response":{"body_mutation":{"body":"eA=="}}}}`},
		{"headers at body", requestBodyEvent(), `{"request_body":{"response":{"header_mutation":{"remove_headers":["x-r"]}}}}`},
		{"request status", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":":status","raw_value":"MjAy"}}]}}}}`},
		{"invalid status", headerEvent(false), `{"response_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":":status","raw_value":"OTk5"}}]}}}}`},
		{"routing", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"remove_headers":["host"]}}}}`},
		{"reserved", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":"x-envoy-test"}}]}}}}`},
		{"framing", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":"content-length","raw_value":"MQ=="}}]}}}}`},
		{"control byte", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":"x-r","raw_value":"DQ=="}}]}}}}`},
		{"text header", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":"x-r","value":"plain"}}]}}}}`},
		{"conditional set", headerEvent(true), `{"request_headers":{"response":{"header_mutation":{"set_headers":[{"header":{"key":"x-r"},"append_action":"ADD_IF_ABSENT"}]}}}}`},
		{"immediate remove", headerEvent(false), `{"immediate_response":{"status":{"code":"Forbidden"},"headers":{"remove_headers":["x-old"]}}}`},
		{"immediate grpc", headerEvent(false), `{"immediate_response":{"status":{"code":"Forbidden"},"grpc_status":{}}}`},
		{"immediate no status", headerEvent(false), `{"immediate_response":{}}`},
		{"immediate details", headerEvent(false), `{"immediate_response":{"status":{"code":"Forbidden"},"details":"` + strings.Repeat("x", 257) + `"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := processingAction(tc.event, decodeReply(t, tc.raw)); err == nil {
				t.Fatalf("accepted %s", tc.raw)
			}
		})
	}
}
