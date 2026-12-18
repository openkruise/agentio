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

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/oauth2"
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
	reasonHTTPCalloutResponded   = "http_callout_responded"
	reasonOAuth2Responded        = "oauth2_responded"
	reasonFilterFailedClosed     = "filter_failed_closed"
	reasonFilterFailedOpen       = "filter_failed_open"
	reasonDestinationAllowed     = "destination_allowed"
	reasonExplicitBypass         = "explicit_bypass"
	reasonMatchedWithoutMutation = "matched_without_mutation"
	reasonNoRuleMatched          = "no_rule_matched"

	reasonProcessingFailed     = "processing_failed"
	reasonExtProcReceiveFailed = "ext_proc_receive_failed"
	reasonExtProcSendFailed    = "ext_proc_send_failed"
	reasonStreamInterrupted    = "stream_interrupted"
)

type messageEffect struct {
	mutationReasons     []string
	blocked             bool
	responseCodeDetails string
}

// observe collects distinct mutations until a terminal reply determines the outcome.
func (e *messageEffect) observe(other messageEffect) {
	if e.blocked {
		return
	}
	if other.blocked || len(e.mutationReasons) == 0 {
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
// explicit policy upstream or forward proxy counts as a target change;
// authorization-only target pinning does not.
func classifyResponse(resp *extProcPb.ProcessingResponse, upstreamMutation bool) messageEffect {
	var common *extProcPb.CommonResponse
	var request bool
	switch r := resp.GetResponse().(type) {
	case *extProcPb.ProcessingResponse_ImmediateResponse:
		return messageEffect{blocked: true, responseCodeDetails: r.ImmediateResponse.GetDetails()}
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
	if request && requestTargetChanged(resp, upstreamMutation) {
		reasons = append(reasons, reasonUpstreamTargetOverridden)
	}
	return messageEffect{mutationReasons: reasons}
}

func requestTargetChanged(resp *extProcPb.ProcessingResponse, upstreamMutation bool) bool {
	proxy := resp.GetDynamicMetadata().GetFields()[proxyMetadataNamespace].GetStructValue()
	return upstreamMutation && responseUpstream(resp) != nil ||
		proxy.GetFields()[proxyAddressField].GetStringValue() != ""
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

// Callout notes can contain arbitrary text, including the same strings as EPE's own replies.
func blockReason(details string, matched []filter.UnitRecord) string {
	for _, unit := range matched {
		for _, action := range unit.FilterActions {
			if action.Kind == filter.ActionErrorClosed {
				return reasonFilterFailedClosed
			}
			if action.Kind == filter.ActionBlock {
				switch action.Filter {
				case httpcallout.FilterName:
					return reasonHTTPCalloutResponded
				case oauth2.FilterName:
					return reasonOAuth2Responded
				}
			}
		}
	}
	switch details {
	case "epe_egress_denied":
		return "egress_denied"
	case "epe_request_authorization_failed":
		return "request_authorization_failed"
	case missingIdentityDetails:
		return "missing_source_identity"
	case engine.ConnectRequestBodyUnsupportedDetails:
		return "connect_request_body_unsupported"
	case connectResponseBodyUnsupportedDetails:
		return "connect_response_body_unsupported"
	case "epe_invalid_route_upstream":
		return "invalid_route_upstream"
	case "epe_invalid_route_mutation":
		return "invalid_route_mutation"
	case "epe_conflicting_upstream_target":
		return "conflicting_upstream_target"
	default:
		return reasonPolicyBlocked
	}
}

// deriveOutcome keeps reasons for the final outcome, in order of precedence.
func deriveOutcome(
	effect messageEffect,
	failureReason string,
	matched []filter.UnitRecord,
	rules []filter.Unit,
) (filter.Disposition, []string) {
	switch {
	case failureReason != "":
		return filter.DispositionError, []string{failureReason}
	case effect.blocked:
		return filter.DispositionBlocked, []string{blockReason(effect.responseCodeDetails, matched)}
	case len(effect.mutationReasons) > 0:
		return filter.DispositionMutated, effect.mutationReasons
	case len(matched) > 0:
		return unchangedOutcome(matched)
	}
	// A no-op HTTP rule still matched. An authorization checkpoint alone
	// does not imply that any TCP rule selected the destination.
	for _, rule := range rules {
		if rule.CheckRequest == nil {
			return filter.DispositionPassthrough, []string{reasonMatchedWithoutMutation}
		}
	}
	return filter.DispositionPassthrough, []string{reasonNoRuleMatched}
}

// A filter's own fail-open Continue used to leave no action record. Keep
// its passthrough result unless another action already accounted for a bypass.
func unchangedOutcome(matched []filter.UnitRecord) (filter.Disposition, []string) {
	var failedOpen, otherAction bool
	var bypass string
	for _, unit := range matched {
		for _, action := range unit.FilterActions {
			if action.Kind == filter.ActionContinueOnError {
				failedOpen = true
				continue
			}
			otherAction = true
			switch action.Kind {
			case filter.ActionErrorOpen:
				failedOpen = true
			case filter.ActionBypass:
				bypass = reasonExplicitBypass
				if action.Filter == engine.DestinationAuthorization {
					bypass = reasonDestinationAllowed
				}
			}
		}
	}
	if failedOpen && !otherAction {
		return filter.DispositionPassthrough, []string{reasonFilterFailedOpen}
	}
	var reasons []string
	if failedOpen {
		reasons = append(reasons, reasonFilterFailedOpen)
	}
	if bypass != "" {
		reasons = append(reasons, bypass)
	}
	if len(reasons) == 0 {
		reasons = append(reasons, reasonMatchedWithoutMutation)
	}
	return filter.DispositionBypassed, reasons
}
