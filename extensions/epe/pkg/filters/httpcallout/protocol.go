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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// Phase identifies the side of the upstream exchange being intercepted.
type Phase string

const (
	// PhaseRequest runs before the request is sent upstream.
	PhaseRequest Phase = "request"
	// PhaseResponse runs before the upstream response is sent to the caller.
	PhaseResponse Phase = "response"
)

// Invocation carries the HTTP message for the current phase to the callout endpoint.
type Invocation struct {
	Subject  SubjectContext `json:"subject,omitzero"`
	Source   SourceContext  `json:"source,omitzero"`
	Request  *HTTPRequest   `json:"request,omitempty"`
	Response *HTTPResponse  `json:"response,omitempty"`
}

// SubjectContext describes the original caller in both phases.
type SubjectContext struct {
	Workload *WorkloadContext `json:"workload,omitempty"`
	Sandbox  *SandboxContext  `json:"sandbox,omitempty"`
}

// WorkloadContext describes the host workload. In Kubernetes, Name is the Pod name.
type WorkloadContext struct {
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// SandboxContext identifies the execution unit by its opaque discovery UID.
type SandboxContext struct {
	UID string `json:"uid"`
}

// SourceContext describes the network source observed by the egress gateway.
type SourceContext struct {
	Address string `json:"address,omitempty"` // Downstream IP address.
}

// Body carries the original HTTP bytes as a base64 JSON string.
type Body []byte

// UnmarshalJSON decodes a base64 string and rejects other JSON representations.
func (b *Body) UnmarshalJSON(raw []byte) error {
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return err
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	*b = data
	return nil
}

// HTTPRequest carries the request target and the headers and body selected for this phase.
type HTTPRequest struct {
	Method    string              `json:"method"`
	Scheme    string              `json:"scheme"`
	Authority string              `json:"authority"` // :authority or Host, including any explicit port.
	Path      string              `json:"path"`      // Verbatim :path, including the query string.
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      *Body               `json:"bodyBase64,omitempty"` // Nil when collection is disabled.
}

// HTTPResponse carries the upstream status and the headers and body selected for this phase.
type HTTPResponse struct {
	StatusCode int                 `json:"statusCode"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Body       *Body               `json:"bodyBase64,omitempty"` // Nil when collection is disabled.
}

// Phase returns the direction of a validated invocation.
func (i Invocation) Phase() Phase {
	if i.Request != nil {
		return PhaseRequest
	}
	return PhaseResponse
}

// Validate requires exactly one HTTP message and checks the caller context.
func (i Invocation) Validate() error {
	if (i.Request == nil) == (i.Response == nil) {
		return fmt.Errorf("callout invocation must contain exactly one of request or response")
	}
	if i.Subject.Sandbox != nil && i.Subject.Sandbox.UID == "" {
		return fmt.Errorf("callout subject.sandbox.uid is required")
	}
	return nil
}

// Action controls how EPE proceeds after the callout.
type Action string

const (
	// ActionContinue applies phase-appropriate mutations and continues.
	ActionContinue Action = "continue"
	// ActionBypass applies the same mutations as continue and skips later
	// callbacks in this phase. Request bypass also bounds response dispatch.
	ActionBypass Action = "bypass"
	// ActionRespond terminates the exchange with a local response instead of
	// the message in flight: in the request phase the upstream is never
	// called, in the response phase the buffered upstream response is
	// discarded.
	ActionRespond Action = "respond"
)

// HeaderOperation names one ordered header mutation.
type HeaderOperation string

const (
	// HeaderSet replaces all existing values.
	HeaderSet HeaderOperation = "set"
	// HeaderAppend adds one value after existing values.
	HeaderAppend HeaderOperation = "append"
	// HeaderRemove removes all values.
	HeaderRemove HeaderOperation = "remove"
)

// HeaderMutation is one ordered request or response header operation. Value
// is required for set and append, and forbidden for remove. A pointer keeps an
// explicit empty value distinct from an omitted value.
type HeaderMutation struct {
	Operation HeaderOperation `json:"operation"`
	Name      string          `json:"name"`
	Value     *string         `json:"value,omitempty"`
}

// RequestMutation contains the changes legal in the request phase.
type RequestMutation struct {
	Headers []HeaderMutation `json:"headers,omitempty"`
	Body    *Body            `json:"bodyBase64,omitempty"`
}

// ResponseMutation contains an upstream response change or a request-phase
// local response. StatusCode is optional for response mutation and required
// for a local response.
type ResponseMutation struct {
	StatusCode *int             `json:"statusCode,omitempty"`
	Headers    []HeaderMutation `json:"headers,omitempty"`
	Body       *Body            `json:"bodyBase64,omitempty"`
}

// Decision is the callout result for the current HTTP message.
type Decision struct {
	Action Action `json:"action"`
	// Reason is an optional audit note, legal only with respond. It feeds
	// RESPONSE_CODE_DETAILS, which lands in one access log line per blocked
	// request; reasonMaxBytes bounds it because nothing downstream does.
	Reason   string            `json:"reason,omitempty"`
	Request  *RequestMutation  `json:"request,omitempty"`
	Response *ResponseMutation `json:"response,omitempty"`
}

// reasonMaxBytes caps Reason. Envoy imposes no limit of its own on
// ImmediateResponse.details.
const reasonMaxBytes = 256

// Validate checks the action and allowed mutations for the invocation phase.
func (d Decision) Validate(phase Phase) error {
	if phase != PhaseRequest && phase != PhaseResponse {
		return fmt.Errorf("unknown callout phase %q", phase)
	}
	if d.Action != ActionContinue && d.Action != ActionBypass && d.Action != ActionRespond {
		return fmt.Errorf("callout action must be continue, bypass or respond, got %q", d.Action)
	}

	if d.Action == ActionRespond {
		if d.Request != nil {
			return fmt.Errorf("respond action must not contain a request mutation")
		}
		if d.Response == nil {
			return fmt.Errorf("respond action has no response")
		}
		if d.Response.StatusCode == nil {
			return fmt.Errorf("respond action has no response status")
		}
		if err := validateReason(d.Reason); err != nil {
			return err
		}
		return validateLocalResponse(d.Response)
	}

	if d.Reason != "" {
		return fmt.Errorf("%s action must not contain a reason", d.Action)
	}
	if phase == PhaseRequest {
		if d.Response != nil {
			return fmt.Errorf("request-phase %s action contains a response mutation", d.Action)
		}
		return validateRequestMutation(d.Request)
	}
	if d.Request != nil {
		return fmt.Errorf("response-phase %s action contains a request mutation", d.Action)
	}
	return validateResponseMutation(d.Response)
}

// validateReason enforces what the value can survive on the way to
// RESPONSE_CODE_DETAILS. Invalid UTF-8 fails the proto3 marshaller and would
// destroy the whole ProcessingResponse. Control bytes are checked byte-wise
// because every byte of a valid multi-byte UTF-8 sequence is 0x80 or above.
func validateReason(reason string) error {
	if reason == "" {
		return nil
	}
	if len(reason) > reasonMaxBytes {
		return fmt.Errorf("callout reason is longer than %d bytes", reasonMaxBytes)
	}
	if !utf8.ValidString(reason) {
		return fmt.Errorf("callout reason is not valid UTF-8")
	}
	for idx := 0; idx < len(reason); idx++ {
		if reason[idx] < 0x20 || reason[idx] == 0x7f {
			return fmt.Errorf("callout reason contains a control byte at offset %d", idx)
		}
	}
	return nil
}

func validateRequestMutation(m *RequestMutation) error {
	if m == nil {
		return nil
	}
	if err := validateHeaderMutations(m.Headers, removalApplies); err != nil {
		return err
	}
	return nil
}

// validateResponseMutation checks a change to the upstream response, which is a
// real message: every header operation reaches it.
func validateResponseMutation(m *ResponseMutation) error {
	return validateResponse(m, removalApplies)
}

// validateLocalResponse checks the response a respond action synthesizes. Envoy
// applies these mutations to a local reply that holds only :status — itself
// unremovable — and adds content-type and content-length afterwards, so a
// removal can never reach a header. Rejecting beats accepting and ignoring.
func validateLocalResponse(m *ResponseMutation) error {
	return validateResponse(m, removalIgnored)
}

func validateResponse(m *ResponseMutation, removal removalMode) error {
	if m == nil {
		return nil
	}
	if m.StatusCode != nil && (*m.StatusCode < 200 || *m.StatusCode > 599) {
		return fmt.Errorf("callout response status %d is outside 200..599", *m.StatusCode)
	}
	if err := validateHeaderMutations(m.Headers, removal); err != nil {
		return err
	}
	return nil
}

// opKinds maps wire operations to the engine kinds the shared name policy is
// expressed over. The append/Add asymmetry stays: one is a wire contract, the
// other is internal.
var opKinds = map[HeaderOperation]filter.HeaderOpKind{
	HeaderSet:    filter.HeaderSet,
	HeaderAppend: filter.HeaderAdd,
	HeaderRemove: filter.HeaderRemove,
}

// removalMode says whether a header removal in this position reaches a message
// that already has headers. Only a local response answers no.
type removalMode bool

const (
	removalApplies removalMode = true
	removalIgnored removalMode = false
)

func validateHeaderMutations(mutations []HeaderMutation, removal removalMode) error {
	for idx, mutation := range mutations {
		kind, known := opKinds[mutation.Operation]
		if !known {
			return fmt.Errorf("header mutation %d has unknown operation %q", idx, mutation.Operation)
		}
		// A remote service gets no more mutation power than a local policy
		// author: the same name policy headermutation enforces applies here.
		if _, err := filter.ValidateHeaderName(kind, mutation.Name); err != nil {
			return fmt.Errorf("header mutation %d: %w", idx, err)
		}
		if mutation.Operation == HeaderRemove {
			if removal == removalIgnored {
				return fmt.Errorf("header mutation %d cannot remove a header from a local response", idx)
			}
			if mutation.Value != nil {
				return fmt.Errorf("header mutation %d remove operation must not contain a value", idx)
			}
			continue
		}
		if mutation.Value == nil {
			return fmt.Errorf("header mutation %d operation %q requires a value", idx, mutation.Operation)
		}
		if !httpguts.ValidHeaderFieldValue(*mutation.Value) {
			return fmt.Errorf("header mutation %d contains an invalid header value", idx)
		}
	}
	return nil
}
