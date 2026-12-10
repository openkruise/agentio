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

// Derivation of the audit outcome from what EPE actually told Envoy.
//
// The access log derives outcomes and reasons from the responses EPE sent to
// Envoy. This keeps mutations dropped during translation out of the audit log.

package extproc

import (
	"slices"

	extProcPb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

const (
	reasonRequestHeadersModified   = "request_headers_modified"
	reasonRequestPathRewritten     = "request_path_rewritten"
	reasonRequestBodyReplaced      = "request_body_replaced"
	reasonResponseHeadersModified  = "response_headers_modified"
	reasonResponseStatusOverridden = "response_status_overridden"
	reasonResponseBodyReplaced     = "response_body_replaced"
	reasonUpstreamTargetOverridden = "upstream_target_overridden"

	reasonPolicyBlocked          = "policy_blocked"
	reasonExplicitBypass         = "explicit_bypass"
	reasonMatchedWithoutMutation = "matched_without_mutation"
	reasonNoRuleMatched          = "no_rule_matched"

	reasonProcessingFailed     = "processing_failed"
	reasonExtProcReceiveFailed = "ext_proc_receive_failed"
	reasonExtProcSendFailed    = "ext_proc_send_failed"
	reasonStreamInterrupted    = "stream_interrupted"
)

type messageEffect struct {
	mutationReasons []string
	blockReason     string
}

// observe collects distinct mutations until a terminal reply determines the outcome.
func (e *messageEffect) observe(other messageEffect) {
	if e.blockReason != "" {
		return
	}
	if other.blockReason != "" || len(e.mutationReasons) == 0 {
		*e = other
		return
	}
	for _, reason := range other.mutationReasons {
		if !slices.Contains(e.mutationReasons, reason) {
			e.mutationReasons = append(e.mutationReasons, reason)
		}
	}
}

// classifyResponse reports what resp tells Envoy to do.
//
// ModeOverride is deliberately not consulted: asking for a body changes no
// message. ClearRouteCache alone is also not a message modification. An
// explicit policy upstream in request metadata counts as a target change;
// authorization-only target pinning does not.
func classifyResponse(resp *extProcPb.ProcessingResponse, upstreamMutation bool) messageEffect {
	var common *extProcPb.CommonResponse
	var request bool
	switch r := resp.GetResponse().(type) {
	case *extProcPb.ProcessingResponse_ImmediateResponse:
		reason := r.ImmediateResponse.GetDetails()
		if reason == "" {
			reason = reasonPolicyBlocked
		}
		return messageEffect{blockReason: reason}
	case *extProcPb.ProcessingResponse_RequestHeaders:
		common, request = r.RequestHeaders.GetResponse(), true
	case *extProcPb.ProcessingResponse_RequestBody:
		common, request = r.RequestBody.GetResponse(), true
	case *extProcPb.ProcessingResponse_ResponseHeaders:
		common = r.ResponseHeaders.GetResponse()
	case *extProcPb.ProcessingResponse_ResponseBody:
		common = r.ResponseBody.GetResponse()
	default:
		return messageEffect{} // Acknowledgements such as trailer replies carry no mutations.
	}
	reasons := commonMutationReasons(common, request)
	if request && upstreamMutation && responseUpstream(resp) != nil {
		reasons = append(reasons, reasonUpstreamTargetOverridden)
	}
	return messageEffect{mutationReasons: reasons}
}

func commonMutationReasons(common *extProcPb.CommonResponse, request bool) []string {
	pseudoHeader, pseudoReason := ":status", reasonResponseStatusOverridden
	headerReason, bodyReason := reasonResponseHeadersModified, reasonResponseBodyReplaced
	if request {
		pseudoHeader, pseudoReason = ":path", reasonRequestPathRewritten
		headerReason, bodyReason = reasonRequestHeadersModified, reasonRequestBodyReplaced
	}

	bodyChanged := common.GetBodyMutation().GetMutation() != nil
	mut := common.GetHeaderMutation()
	headersChanged := len(mut.GetRemoveHeaders()) > 0
	var pseudoChanged bool
	for _, header := range mut.GetSetHeaders() {
		switch header.GetHeader().GetKey() {
		case pseudoHeader:
			pseudoChanged = true
		case "content-length":
			// Body replacement emits its own Content-Length update.
			headersChanged = headersChanged || !bodyChanged
		default:
			headersChanged = true
		}
	}

	var reasons []string
	if headersChanged {
		reasons = append(reasons, headerReason)
	}
	if pseudoChanged {
		reasons = append(reasons, pseudoReason)
	}
	if bodyChanged {
		reasons = append(reasons, bodyReason)
	}
	return reasons
}

// deriveOutcome keeps reasons for the final outcome, in order of precedence.
func deriveOutcome(
	effect messageEffect,
	failureReason string,
	matched []filter.UnitRecord,
) (filter.Disposition, []string) {
	switch {
	case failureReason != "":
		return filter.DispositionError, []string{failureReason}
	case effect.blockReason != "":
		return filter.DispositionBlocked, []string{effect.blockReason}
	case len(effect.mutationReasons) > 0:
		return filter.DispositionMutated, effect.mutationReasons
	case len(matched) > 0:
		for _, unit := range matched {
			for _, action := range unit.FilterActions {
				if action.Kind == filter.ActionBypass {
					return filter.DispositionBypassed, []string{reasonExplicitBypass}
				}
			}
		}
		return filter.DispositionBypassed, []string{reasonMatchedWithoutMutation}
	default:
		return filter.DispositionPassthrough, []string{reasonNoRuleMatched}
	}
}
