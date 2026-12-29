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

package httpratelimit_test

import (
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpratelimit"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
)

func TestPerCallerAcrossHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := enginetest.NewSingleFilter(t, enginetest.SingleFilter{
			Definition: httpratelimit.Definition(0),
			Payload:    `{"requests":1,"per":"1m"}`,
		})
		request := func(host, caller string) *enginetest.RequestBuilder {
			return enginetest.NewRequest("GET", host, "/").Workload("ns", caller, nil)
		}

		first := h.Run(t, request("a.example.com", "app"))
		first.RequirePassthrough(t)
		if first.ModeOverride != nil {
			t.Fatalf("unexpected body subscription: %v", first.ModeOverride)
		}
		h.Run(t, request("a.example.com", "other")).RequirePassthrough(t)
		denied := h.Run(t, request("b.example.com", "app"))
		denied.RequireBlocked(t, http.StatusTooManyRequests)
		if denied.ImmediateDetails != "rate_limited" {
			t.Fatalf("unexpected response details: %q", denied.ImmediateDetails)
		}
		headers := denied.Raw[0].GetImmediateResponse().GetHeaders().GetSetHeaders()
		if len(headers) != 1 || headers[0].GetHeader().GetKey() != "retry-after" ||
			string(headers[0].GetHeader().GetRawValue()) != "60" {
			t.Fatalf("want Retry-After: 60, got %v", headers)
		}
	})
}

func TestSandboxBeforeWorkload(t *testing.T) {
	h := enginetest.NewSingleFilter(t, enginetest.SingleFilter{
		Definition: httpratelimit.Definition(0),
		Payload:    `{"requests":1,"per":"1h"}`,
	})
	request := func(sandbox, workload string) *enginetest.RequestBuilder {
		return enginetest.NewRequest("GET", "example.com", "/").Subject(subject.Subject{
			Sandbox:  &subject.Sandbox{UID: sandbox},
			Workload: subject.Workload{UID: workload},
		})
	}
	h.Run(t, request("a", "host")).RequirePassthrough(t)
	h.Run(t, request("b", "host")).RequirePassthrough(t)
	h.Run(t, request("a", "other")).RequireBlocked(t, http.StatusTooManyRequests)
	h.Run(t, request("", "a")).RequirePassthrough(t)
	h.Run(t, request("", "a")).RequireBlocked(t, http.StatusTooManyRequests)
}

func TestSharedAcrossCallers(t *testing.T) {
	h := enginetest.NewSingleFilter(t, enginetest.SingleFilter{
		Definition: httpratelimit.Definition(1),
		Payload:    `{"requests":1,"per":"1h","shared":true}`,
	})
	h.Run(t, enginetest.NewRequest("GET", "example.com", "/").Workload("ns", "a", nil)).RequirePassthrough(t)
	h.Run(t, enginetest.NewRequest("GET", "example.com", "/").Workload("ns", "b", nil)).
		RequireBlocked(t, http.StatusTooManyRequests)
}
