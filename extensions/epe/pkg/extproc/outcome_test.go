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
	"reflect"
	"slices"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extProcV3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	envoyTypeV3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

func setHeader(name, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header: &corev3.HeaderValue{Key: name, RawValue: []byte(value)},
	}
}

// requestHeadersResp wraps a CommonResponse in the request-headers arm.
func requestHeadersResp(common *extProcPb.CommonResponse) *extProcPb.ProcessingResponse {
	return &extProcPb.ProcessingResponse{
		Response: &extProcPb.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extProcPb.HeadersResponse{Response: common},
		},
	}
}

func TestClassifyResponse(t *testing.T) {
	// emptyMutation reproduces what commonResponse always allocates
	// (translate.go:154): a non-nil but empty HeaderMutation. Judging
	// nil-ness instead of contents would call every response mutated.
	emptyMutation := &extProcPb.CommonResponse{HeaderMutation: &extProcPb.HeaderMutation{}}

	tests := []struct {
		name string
		resp *extProcPb.ProcessingResponse
		want messageEffect
	}{
		{"nil response", nil, messageEffect{}},
		{"nil oneof", &extProcPb.ProcessingResponse{}, messageEffect{}},
		{
			"request headers passthrough singleton shape",
			requestHeadersResp(nil),
			messageEffect{},
		},
		{
			"request headers with allocated but empty mutation",
			requestHeadersResp(emptyMutation),
			messageEffect{},
		},
		{
			"request headers set header",
			requestHeadersResp(&extProcPb.CommonResponse{
				HeaderMutation: &extProcPb.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{setHeader("x-a", "1")},
				},
			}),
			messageEffect{mutationReasons: []string{"request_headers_modified"}},
		},
		{
			"request headers remove header",
			requestHeadersResp(&extProcPb.CommonResponse{
				HeaderMutation: &extProcPb.HeaderMutation{RemoveHeaders: []string{"x-a"}},
			}),
			messageEffect{mutationReasons: []string{"request_headers_modified"}},
		},
		{
			"request headers and path changed together",
			requestHeadersResp(&extProcPb.CommonResponse{
				HeaderMutation: &extProcPb.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{setHeader("x-a", "1"), setHeader(":path", "/other")},
				},
			}),
			messageEffect{mutationReasons: []string{"request_headers_modified", "request_path_rewritten"}},
		},
		{
			"request headers clear route cache only is not a modification",
			requestHeadersResp(&extProcPb.CommonResponse{
				HeaderMutation:  &extProcPb.HeaderMutation{},
				ClearRouteCache: true,
			}),
			messageEffect{},
		},
		{
			"request body mutation",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_RequestBody{
					RequestBody: &extProcPb.BodyResponse{Response: &extProcPb.CommonResponse{
						HeaderMutation: &extProcPb.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{setHeader("content-length", "8")},
						},
						BodyMutation: &extProcPb.BodyMutation{
							Mutation: &extProcPb.BodyMutation_Body{Body: []byte("replaced")},
						},
					}},
				},
			},
			messageEffect{mutationReasons: []string{"request_body_replaced"}},
		},
		{
			// A BodyMutation whose oneof is unset replaces no byte of the body,
			// so it is not a mutation. Judging the BodyMutation's nil-ness
			// instead of its contents would over-report enforcement here, which
			// is the one direction this derivation must not err in.
			"request body mutation with unset oneof is not a modification",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_RequestBody{
					RequestBody: &extProcPb.BodyResponse{Response: &extProcPb.CommonResponse{
						HeaderMutation: &extProcPb.HeaderMutation{},
						BodyMutation:   &extProcPb.BodyMutation{},
					}},
				},
			},
			messageEffect{},
		},
		{
			"response headers status rewrite counts, unlike ParseVerdict.Kind",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_ResponseHeaders{
					ResponseHeaders: &extProcPb.HeadersResponse{Response: &extProcPb.CommonResponse{
						HeaderMutation: &extProcPb.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{setHeader(":status", "418"), setHeader("x-a", "1")},
						},
					}},
				},
			},
			messageEffect{mutationReasons: []string{"response_headers_modified", "response_status_overridden"}},
		},
		{
			"response headers bare ack",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_ResponseHeaders{
					ResponseHeaders: &extProcPb.HeadersResponse{},
				},
			},
			messageEffect{},
		},
		{
			"response body mutation",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_ResponseBody{
					ResponseBody: &extProcPb.BodyResponse{Response: &extProcPb.CommonResponse{
						HeaderMutation: &extProcPb.HeaderMutation{},
						BodyMutation: &extProcPb.BodyMutation{
							Mutation: &extProcPb.BodyMutation_Body{Body: []byte("x")},
						},
					}},
				},
			},
			messageEffect{mutationReasons: []string{"response_body_replaced"}},
		},
		{
			"immediate response",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_ImmediateResponse{
					ImmediateResponse: &extProcPb.ImmediateResponse{
						Status: &envoyTypeV3.HttpStatus{Code: envoyTypeV3.StatusCode(403)},
					},
				},
			},
			messageEffect{blocked: true},
		},
		{
			"immediate response with reason",
			immediateFromReply(filter.Reply{Status: 403, Details: "epe_egress_denied"}),
			messageEffect{blocked: true, responseCodeDetails: "epe_egress_denied"},
		},
		{
			"request trailers ack",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_RequestTrailers{
					RequestTrailers: &extProcPb.TrailersResponse{},
				},
			},
			messageEffect{},
		},
		{
			"response trailers ack",
			&extProcPb.ProcessingResponse{
				Response: &extProcPb.ProcessingResponse_ResponseTrailers{
					ResponseTrailers: &extProcPb.TrailersResponse{},
				},
			},
			messageEffect{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, upstreamMutation := range []bool{false, true} {
				if got := classifyResponse(tc.resp, upstreamMutation); !reflect.DeepEqual(got, tc.want) {
					t.Errorf("classifyResponse(upstreamMutation=%v) = %v, want %v", upstreamMutation, got, tc.want)
				}
			}
		})
	}
}

// A NeedBody response is the passthrough singleton cloned with a ModeOverride
// attached (request.go:165-167). Asking Envoy for the body changes no message,
// so it must not read as a mutation.
func TestClassifyResponse_ModeOverrideOnlyIsNotAMutation(t *testing.T) {
	resp := cloneResponse(defaultPassThrough[0])
	resp.ModeOverride = &extProcV3.ProcessingMode{
		RequestBodyMode: extProcV3.ProcessingMode_BUFFERED,
	}

	if got := classifyResponse(resp, true); !reflect.DeepEqual(got, messageEffect{}) {
		t.Errorf("classifyResponse(ModeOverride only) = %v, want no effect", got)
	}
}

func TestMessageEffect_ObserveKeepsStrongest(t *testing.T) {
	none := messageEffect{}
	mutated := messageEffect{mutationReasons: []string{"request_headers_modified"}}
	blocked := messageEffect{blocked: true}
	tests := []struct {
		name  string
		start messageEffect
		next  messageEffect
		want  messageEffect
	}{
		{"none then mutated", none, mutated, mutated},
		{"mutated then none holds", mutated, none, mutated},
		{"mutated then blocked", mutated, blocked, blocked},
		{"blocked then mutated holds", blocked, mutated, blocked},
		{"none then none", none, none, none},
		{
			"mutations accumulate without duplicates",
			mutated,
			messageEffect{mutationReasons: []string{"request_headers_modified", "request_body_replaced"}},
			messageEffect{mutationReasons: []string{"request_headers_modified", "request_body_replaced"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.start
			got.observe(tc.next)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("observe() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDeriveOutcome(t *testing.T) {
	none := messageEffect{}
	mutated := messageEffect{mutationReasons: []string{"request_headers_modified"}}
	blocked := messageEffect{blocked: true}
	matched := []filter.UnitRecord{{}}
	bypassed := []filter.UnitRecord{{FilterActions: []filter.UnitAction{{Kind: filter.ActionBypass}}}}
	failedOpen := []filter.UnitRecord{{FilterActions: []filter.UnitAction{{Kind: filter.ActionErrorOpen}}}}
	continued := []filter.UnitRecord{{FilterActions: []filter.UnitAction{{Kind: filter.ActionContinueOnError}}}}
	bodyFailure := []filter.UnitRecord{{FilterActions: []filter.UnitAction{
		{Kind: filter.ActionNeedBody}, {Kind: filter.ActionContinueOnError},
	}}}
	tests := []struct {
		name          string
		effect        messageEffect
		failureReason string
		matched       []filter.UnitRecord
		want          filter.Disposition
		wantReason    string
	}{
		{"no units, nothing sent", none, "", nil, filter.DispositionPassthrough, "no_rule_matched"},
		{"units matched, nothing modified", none, "", matched, filter.DispositionBypassed, "matched_without_mutation"},
		{"explicit bypass", none, "", bypassed, filter.DispositionBypassed, "explicit_bypass"},
		{"fail open", none, "", failedOpen, filter.DispositionBypassed, "filter_failed_open"},
		{"filter continued on error", none, "", continued, filter.DispositionPassthrough, "filter_failed_open"},
		{"body callback continued on error", none, "", bodyFailure, filter.DispositionBypassed, "filter_failed_open"},
		{"block after failed continue", blocked, "", continued, filter.DispositionBlocked, "policy_blocked"},
		{
			"mutation after failed continue",
			mutated,
			"",
			continued,
			filter.DispositionMutated,
			"request_headers_modified",
		},
		{
			"mutation wins over fail open",
			mutated,
			"",
			failedOpen,
			filter.DispositionMutated,
			"request_headers_modified",
		},
		{"mutation wins over bypass", mutated, "", bypassed, filter.DispositionMutated, "request_headers_modified"},
		{"block wins over matching", blocked, "", matched, filter.DispositionBlocked, "policy_blocked"},
		{
			"error wins over block",
			blocked,
			"ext_proc_send_failed",
			matched,
			filter.DispositionError,
			"ext_proc_send_failed",
		},
		{"error with nothing sent", none, "stream_interrupted", nil, filter.DispositionError, "stream_interrupted"},
		{"block without matched units", blocked, "", nil, filter.DispositionBlocked, "policy_blocked"},
		// A mutation with no matched unit would mean EPE modified a message no
		// policy selected. Report the modification rather than hiding it.
		{"mutation without matched units", mutated, "", nil, filter.DispositionMutated, "request_headers_modified"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reasons := deriveOutcome(tc.effect, tc.failureReason, tc.matched, nil)
			if got != tc.want {
				t.Errorf("deriveOutcome() = %q, want %q", got, tc.want)
			}
			if !slices.Equal(reasons, []string{tc.wantReason}) {
				t.Errorf("deriveOutcome() reasons = %v, want [%s]", reasons, tc.wantReason)
			}
		})
	}
}

func TestBypassAfterFailOpen(t *testing.T) {
	matched := []filter.UnitRecord{
		{FilterActions: []filter.UnitAction{{Kind: filter.ActionErrorOpen}, {Kind: filter.ActionContinueOnError}}},
		{FilterActions: []filter.UnitAction{{Kind: filter.ActionBypass}}},
	}
	got, reasons := deriveOutcome(messageEffect{}, "", matched, nil)
	if got != filter.DispositionBypassed || !slices.Equal(reasons, []string{"filter_failed_open", "explicit_bypass"}) {
		t.Fatalf("outcome = %s, reasons = %v", got, reasons)
	}
}

func TestLocalReplyReasons(t *testing.T) {
	for _, tc := range []struct {
		filter  string
		details string
		want    string
	}{
		{"httpcallout", "", "http_callout_responded"},
		{"httpcallout", "epe_egress_denied", "http_callout_responded"},
		{"other", "arbitrary note", "policy_blocked"},
		{"destination_authorization", "epe_egress_denied", "egress_denied"},
	} {
		matched := []filter.UnitRecord{
			{FilterActions: []filter.UnitAction{{Kind: filter.ActionBlock, Filter: tc.filter}}},
		}
		resp := immediateFromReply(filter.Reply{Status: 403, Details: tc.details})
		got, reasons := deriveOutcome(classifyResponse(resp, false), "", matched, nil)
		if got != filter.DispositionBlocked || !slices.Equal(reasons, []string{tc.want}) {
			t.Errorf("%+v: outcome = %s, reasons = %v", tc, got, reasons)
		}
	}
}
