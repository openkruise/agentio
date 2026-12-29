// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Full-chain terminal-action scenarios (Block / Bypass short-circuit
// semantics and passthrough fallbacks) driven through the enginetest
// harness with the production filter chain; see
// extensions/epe/pkg/testing/enginetest/doc.go for the layering
// convention.
package securityprofile

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
	"github.com/openkruise/agentio/extensions/epe/pkg/wiring"
	"github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/krt"
)

// blockedAppProfileYAML renders a SecurityProfile named "p1" in namespace
// "default" selecting app=blocked pods, with the given rules block appended
// verbatim (each rule indented under "rules:").
func blockedAppProfileYAML(rulesYAML string) string {
	return `
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: p1
  namespace: default
spec:
  selector:
    matchLabels:
      app: blocked
  rules:
` + rulesYAML
}

// otherSelectorProfileYAML is a profile whose selector matches no test pod
// (app=other), used by the no-profile-match passthrough scenarios.
const otherSelectorProfileYAML = `
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: p1
  namespace: default
spec:
  selector:
    matchLabels:
      app: other
`

// blockedPeerRequest builds a request from the default/pod-x pod carrying
// the app=blocked label, matching blockedAppProfileYAML's selector.
func blockedPeerRequest(method, host, path string) *enginetest.RequestBuilder {
	return enginetest.NewRequest(method, host, path).
		Workload("default", "pod-x", map[string]string{"app": "blocked"})
}

func TestHandleRequestHeaders_BlockMatched(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: block-secret-path
    match:
    - domains:
      - "*"
      paths:
      - type: Prefix
        value: /admin
      methods:
      - GET
    actions:
      block:
        statusCode: 451
        body: '{"error":"forbidden"}'
`))

	verdict := h.Run(t, blockedPeerRequest("GET", "api.example.com", "/admin/keys"))
	verdict.RequireBlocked(t, 451)
	if want := `{"error":"forbidden"}`; verdict.ImmediateBody != want {
		t.Errorf("body: want %q, got %q", want, verdict.ImmediateBody)
	}
}

func TestHandleRequestHeaders_BlockNotMatched_FallsThrough(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: block-admin
    match:
    - domains:
      - "*"
      paths:
      - type: Prefix
        value: /admin
      methods:
      - GET
    actions:
      block:
        statusCode: 403
`))

	h.Run(t, blockedPeerRequest("POST", "api.example.com", "/v1/chat")).
		RequirePassthrough(t)
}

// TestHandleRequestHeaders_NoProfileMatch verifies the passthrough path when
// no profile selector matches the pod labels.
func TestHandleRequestHeaders_NoProfileMatch(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(otherSelectorProfileYAML)

	h.Run(t, blockedPeerRequest("GET", "api.example.com", "/x")).
		RequirePassthrough(t)
}

// TestHandleRequestHeaders_RuleWithEmptyActions covers the passthrough path
// when a rule matches but its Actions struct is zero-valued (no Block, no
// Bypass): every filter returns Continue and the request falls through.
func TestHandleRequestHeaders_RuleWithEmptyActions(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: no-actions
    match:
    - domains:
      - "*"
    actions: {}
`))

	h.Run(t, blockedPeerRequest("GET", "api.example.com", "/x")).
		RequirePassthrough(t)
}

// TestHandleRequestHeaders_BypassMatched_ForwardsUnmodified verifies a Bypass
// rule short-circuits the chain with a passthrough response (NOT an
// ImmediateResponse, which would terminate the request).
func TestHandleRequestHeaders_BypassMatched_ForwardsUnmodified(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: trust-internal
    match:
    - domains:
      - internal.local
    actions:
      bypass: true
`))

	verdict := h.Run(t, blockedPeerRequest("GET", "internal.local", "/anything"))
	verdict.RequireBypassed(t)
	// The subject is the exemption itself, and "bypassed" alone only means
	// matched-but-unmodified: name the action that produced it.
	verdict.RequireAction(t, ":bypass:")
}

// TestHandleRequestHeaders_BypassNotMatched_FallsThroughToBlock verifies the
// bypass filter only short-circuits when the rule explicitly opts in. A rule
// that has Block but no Bypass must still produce the Block response.
func TestHandleRequestHeaders_BypassNotMatched_FallsThroughToBlock(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: block-only
    match:
    - domains:
      - "*"
    actions:
      block:
        statusCode: 403
`))

	h.Run(t, blockedPeerRequest("GET", "api.example.com", "/x")).
		RequireBlocked(t, 403)
}

func TestHandleRequestHeaders_BypassRunsLastWithinRule(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: deny
    match:
    - domains: ["denied.example.com"]
    actions:
      bypass: true
      block: {statusCode: 451}
  - name: modify
    match:
    - domains: ["*"]
    actions:
      bypass: true
      headerManipulation:
        set: [{name: x-client, value: worker}]
  - name: fallback
    match:
    - domains: ["*"]
    actions:
      block: {statusCode: 403}
`))

	h.Run(t, blockedPeerRequest("GET", "denied.example.com", "/")).RequireBlocked(t, 451)
	verdict := h.Run(t, blockedPeerRequest("GET", "api.example.com", "/"))
	verdict.RequireHeader(t, "x-client", "worker")
	verdict.RequireAction(t, "bypass:bypass:")
	verdict.RequireOutcome(t, "mutated")
}

// Exercise the internal payloads in production order. An explicit trailing
// bypass finishes the rule only after credentials and rewrites have run.
func TestHandleRequestHeaders_ForwardingFinishesMatchedRule(t *testing.T) {
	secrets := []*corev1.Secret{newAPIKeySecret("default", "model-key", "test-token")}
	regs, err := wiring.BuildFilters(wiring.Deps{
		Providers: &extensionprovider.Registry{},
		Secrets:   tokentransform.NewSecretSource(krt.NewStaticCollection(nil, secrets), "default"),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgs, errs := filter.Project(regs, map[string]json.RawMessage{
		"route": json.RawMessage(`{"destinations":[{"host":"192.0.2.10","port":8443}]}`),
		"tokentransform": json.RawMessage(`{
			"credentialRef":{"secret":{"name":"model-key","namespace":"default"}},
			"apiKey":{"targetHeaders":{"names":["authorization"]},"value":{"template":"Bearer {{ .Token }}"}}
		}`),
		"rewrite": json.RawMessage(`{
			"authority":"llm.example.com","path":{"prefix":{"match":"/v1/","replacement":"/provider/"}}
		}`),
		"bypass": json.RawMessage(`{}`),
	})
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	units := []engine.Unit{
		{ID: filter.UnitID{Scope: "default/p1", Name: "model"}, Cfgs: cfgs},
		{
			Cfgs: make([]any, len(regs)),
			CheckRequest: func(context.Context, *filter.Stream) (filter.Action, error) {
				return filter.Stop(filter.Reply{Status: 451}), nil
			},
		},
	}
	h := enginetest.New(t, enginetest.Options{
		Registrations:    regs,
		AuthorizeRequest: egressauthz.NewAggregate(nil).Authorize,
		Resolve: func(context.Context, subject.Subject, *httpreq.HTTPRequest) (engine.Resolution, error) {
			return engine.Resolution{Units: units}, nil
		},
	})
	verdict := h.Run(t, blockedPeerRequest("POST", "api.example.com", "/v1/chat?k=a%2Fb&k=z").Scheme("https"))
	if verdict.Err != nil {
		t.Fatal(verdict.Err)
	}
	verdict.RequireOutcome(t, "mutated")
	verdict.RequireUpstream(t, "192.0.2.10:8443")
	verdict.RequireHeader(t, "authorization", "Bearer test-token")
	verdict.RequireHeader(t, ":authority", "llm.example.com")
	verdict.RequireHeader(t, ":path", "/provider/chat?k=a%2Fb&k=z")
	want := []string{
		"route:mutate:default/p1/model#0",
		"tokentransform:mutate:default/p1/model#0",
		"rewrite:mutate:default/p1/model#0",
		"bypass:bypass:default/p1/model#0",
	}
	if got := accessLogEntry(t, verdict).Actions; !slices.Equal(got, want) {
		t.Errorf("actions = %v, want %v", got, want)
	}
}

func TestHandleRequestHeaders_ProxyPreservesHeadersAndTerminatesBeforeBypass(t *testing.T) {
	h := New(t, Options{AuthorizeRequest: egressauthz.NewAggregate(dns.NewClient(nil, 0)).Authorize})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: modify-proxy-and-bypass
    match:
    - domains: ["*"]
      schemes: ["http"]
    actions:
      bypass: true
      headerManipulation:
        set:
        - name: x-before-bypass
          value: preserved
      proxy:
        url: http://192.0.2.20:8080
  - name: block-later
    match:
    - domains: ["*"]
    actions:
      block:
        statusCode: 403
`))

	request := enginetest.NewRequest("GET", "203.0.113.10", "/x").
		Scheme("http").
		Subject(subject.Subject{Workload: subject.Workload{
			UID:       "worker",
			Namespace: "default",
			Name:      "pod-x",
			Labels:    map[string]string{"app": "blocked"},
		}})
	verdict := h.Run(t, request)
	verdict.RequireHeader(t, "x-before-bypass", "preserved")
	verdict.RequireAction(t, "proxy:bypass:")
	verdict.RequireOutcome(t, "mutated")
	metadata := verdict.Raw[0].GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue()
	if metadata.GetFields()["address"].GetStringValue() != "192.0.2.20:8080" {
		t.Fatalf("proxy selection was not preserved: %v", metadata)
	}
}

// TestHandleRequestHeaders_BypassRuleSkipsLaterBlockRule verifies cross-rule
// short-circuit semantics: an earlier Bypass rule prevents a later Block rule
// from running, even though the Block rule would otherwise match.
func TestHandleRequestHeaders_BypassRuleSkipsLaterBlockRule(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: bypass-internal-first
    match:
    - domains:
      - internal.local
    actions:
      bypass: true
  - name: block-everything-else
    match:
    - domains:
      - "*"
    actions:
      block:
        statusCode: 403
`))

	verdict := h.Run(t, blockedPeerRequest("GET", "internal.local", "/anything"))
	verdict.RequireBypassed(t)
	// The earlier bypass rule is what must have fired, not merely some rule
	// that matched and left the wire alone.
	verdict.RequireAction(t, ":bypass:")
}

// TestHandleRequestHeaders_BlockRuleBeatsLaterBypassRule sanity-checks the
// reverse order: a Block rule that matches first must short-circuit before
// the engine ever reaches a later Bypass rule.
func TestHandleRequestHeaders_BlockRuleBeatsLaterBypassRule(t *testing.T) {
	h := New(t, Options{})
	h.Fixture.ApplyYAML(blockedAppProfileYAML(`  - name: block-first
    match:
    - domains:
      - "*"
    actions:
      block:
        statusCode: 451
  - name: bypass-second
    match:
    - domains:
      - "*"
    actions:
      bypass: true
`))

	h.Run(t, blockedPeerRequest("GET", "api.example.com", "/x")).
		RequireBlocked(t, 451)
}
