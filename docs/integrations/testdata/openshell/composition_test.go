// SPDX-License-Identifier: Apache-2.0

package openshell_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"istio.io/istio/pkg/test"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/securityprofile"
	"github.com/openkruise/agentio/pkg/features"
)

// A provider can narrow access for one sandbox. A continue decision must
// still reach the native rule, even when the caller reuses a request ID.
func TestScenario_HTTPCalloutSandboxAndNativeBlock(t *testing.T) {
	test.SetForTest(t, &features.SandboxMode, true)
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var inv httpcallout.Invocation
		if err := json.NewDecoder(r.Body).Decode(&inv); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if inv.Request == nil || len(inv.Request.Headers) != 0 || inv.Request.Body != nil {
			t.Error("expected a metadata-only request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if inv.Subject.Sandbox == nil || inv.Subject.Sandbox.UID == "" {
			t.Error("missing sandbox subject")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result := `{"action":"respond","response":{"statusCode":403}}`
		if inv.Subject.Sandbox.UID == "kruise:current" {
			result = `{"action":"continue"}`
		}
		if _, err := fmt.Fprint(w, result); err != nil {
			t.Error(err)
		}
	}))
	defer provider.Close()
	providers := &extensionprovider.Registry{}
	defer providers.Close()
	err := providers.Apply(&configv1.AgentioConfig{ExtensionProviders: []*configv1.ExtensionProvider{{
		Name: "task-check",
		Provider: &configv1.ExtensionProvider_HttpCallout{
			HttpCallout: &configv1.HTTPCalloutProvider{Url: provider.URL},
		},
	}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := securityprofile.New(t, securityprofile.Options{Providers: providers})
	h.Fixture.ApplyYAML(`apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata: {name: reports, namespace: demo}
spec:
  selector: {matchLabels: {app: reporter}}
  rules:
  - name: task-check
    match: [{domains: [reports.example.com]}]
    actions:
      httpCallout: {provider: {name: task-check}, request: {}, failStrategy: Block}
  - name: stop-writes
    match: [{domains: [reports.example.com], methods: [POST]}]
    actions:
      block: {statusCode: 451}
`)
	for _, tc := range []struct {
		app, uid, method string
		stop             int
		calls            int32
	}{
		{"reporter", "current", "GET", 0, 1},
		{"reporter", "other", "GET", 403, 1},
		{"reporter", "current", "POST", 451, 1},
		{"unselected", "other", "GET", 0, 0},
	} {
		t.Run(tc.app+"/"+tc.uid+"/"+tc.method, func(t *testing.T) {
			before := calls.Load()
			req := enginetest.NewRequest(tc.method, "reports.example.com", "/weekly").
				Subject(subject.Subject{
					Workload: subject.Workload{
						Namespace: "demo",
						Name:      "report",
						Labels:    map[string]string{"app": tc.app},
					},
					Sandbox: &subject.Sandbox{UID: "kruise:" + tc.uid},
				}).Header("x-team", "current").RequestID("shared-id")
			v := h.Run(t, req)
			if tc.stop == 0 {
				v.RequirePassthrough(t)
			} else {
				v.RequireBlocked(t, tc.stop)
			}
			if got := calls.Load() - before; got != tc.calls {
				t.Fatalf("provider calls = %d, want %d", got, tc.calls)
			}
		})
	}
}
