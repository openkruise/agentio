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

// Scenario tests drive the real extproc.Server over a scripted Envoy stream
// with tokentransform's own payload schema — no policy CRD, so the CRD's
// defaulting never runs and the filter-side defaults (target header, fail
// strategy) are what these scenarios pin. CRD-shaped payload translation is
// testing/securityprofile's job.
package tokentransform_test

import (
	"encoding/json"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openkruise/agentio/pkg/krt"

	"github.com/openkruise/agentio/extensions/epe/pkg/credential/credentialtest"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/enginetest"
)

func TestScenario_JSONCredentialPlaceholderReplacement(t *testing.T) {
	for _, source := range []struct {
		kind       string
		expression string
	}{
		{"cel", `cel.bind(decoded, json.decode(token), header.value.replace("aaa_placeHolder", decoded["apiKey"]))`},
		{"template", `{{- $decoded := mustFromJson .Token -}}{{ .Header.Value | replace "aaa_placeHolder" $decoded.apiKey }}`},
	} {
		for _, tc := range []struct {
			name      string
			token     string
			failure   string
			wantError bool
		}{
			{"valid", `{"apiKey":"provider-token"}`, "Block", false},
			{"invalid blocks", "not-json", "Block", true},
			{"invalid passes through", "not-json", "Allow", true},
			{"missing key", `{"other":"unused"}`, "Block", true},
			{"non-string key", `{"apiKey":123}`, "Block", true},
		} {
			t.Run(source.kind+"/"+tc.name, func(t *testing.T) {
				provider := credentialtest.NewAPIKeyProvider(t, tc.token)
				payload, err := json.Marshal(map[string]any{
					"failStrategy":  tc.failure,
					"credentialRef": map[string]any{"credentialProvider": map[string]any{"name": "provider"}},
					"apiKey": map[string]any{
						"targetHeaders": map[string]any{
							"cel": `request.headers.filter(name, request.headers[name].contains("aaa_placeHolder"))`,
						},
						"value": map[string]any{source.kind: source.expression},
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				h := newInjectHarnessWithDeps(t, string(payload), tokentransform.Deps{
					ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil),
				})
				verdict := h.Run(t, injectRequest().
					SandboxToken("request-1", "sandbox-access-token", "sandbox-client").
					Header("authorization", "Bearer aaa_placeHolder").
					Header("x-api-key", "aaa_placeHolder").
					Header("x-other", "keep"))
				if tc.wantError {
					if tc.failure == "Allow" {
						verdict.RequirePassthrough(t)
					} else {
						verdict.RequireBlocked(t, 403)
					}
					if len(verdict.RequestHeaderOps) != 0 {
						t.Fatalf("failed transformation left mutations: %+v", verdict.RequestHeaderOps)
					}
					return
				}
				verdict.RequireOutcome(t, "mutated")
				verdict.RequireHeader(t, "authorization", "Bearer provider-token")
				verdict.RequireHeader(t, "x-api-key", "provider-token")
				if got := verdict.RequestHeaderValues("x-other"); len(got) != 0 {
					t.Fatalf("unselected header mutated: %v", got)
				}
				if got := provider.Calls.Load(); got != 1 {
					t.Fatalf("provider calls = %d, want 1", got)
				}
			})
		}
	}
}

const injectPayload = `{
	"credentialRef": {"secret": {"name": "api-cred", "namespace": "test-ns"}},
	"apiKey": {"valueTemplate": "Bearer {{ .Token }}"}
}`

func newInjectHarness(t *testing.T, payload string, objects ...*corev1.Secret) *enginetest.Harness {
	t.Helper()
	return newInjectHarnessWithDeps(t, payload, tokentransform.Deps{}, objects...)
}

func newInjectHarnessWithDeps(
	t *testing.T,
	payload string,
	deps tokentransform.Deps,
	objects ...*corev1.Secret,
) *enginetest.Harness {
	t.Helper()
	deps.SecretSource = tokentransform.NewSecretSource(krt.NewStaticCollection(nil, objects), "test-ns")
	return enginetest.NewSingleFilter(t, enginetest.SingleFilter{
		Definition: tokentransform.NewDefinition(deps),
		Payload:    payload,
	})
}

func apiKeySecret(namespace, name, token string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Data:       map[string][]byte{"apiKey": []byte(token)},
	}
}

func injectRequest() *enginetest.RequestBuilder {
	return enginetest.NewRequest("GET", "api.example.com", "/v1").
		Workload("test-ns", "sandbox-a", map[string]string{"app": "sandbox"})
}

// The golden path: the Secret is read, the value template renders the token,
// and — via the filter-side default — the mutation lands on the lower-cased
// authorization header.
func TestScenario_SecretTokenInjectedIntoDefaultHeader(t *testing.T) {
	h := newInjectHarness(t, injectPayload, apiKeySecret("test-ns", "api-cred", "secret-token-123"))
	verdict := h.Run(t, injectRequest())
	verdict.RequireOutcome(t, "mutated")
	verdict.RequireHeader(t, "authorization", "Bearer secret-token-123")
}

// One targetHeaders selector drives one credential fetch into multiple
// headers, and the shared value source lands on each lower-cased name.
func TestScenario_SecretTokenInjectedIntoMultipleHeaders(t *testing.T) {
	payload := `{
			"credentialRef": {"secret": {"name": "api-cred", "namespace": "test-ns"}},
			"apiKey": {
				"targetHeaders": {"names": ["Authorization", "X-API-Key"]},
				"value": {"template": "Bearer {{ .Token }}"}
			}
		}`
	h := newInjectHarness(t, payload, apiKeySecret("test-ns", "api-cred", "secret-token-123"))
	verdict := h.Run(t, injectRequest())
	verdict.RequireOutcome(t, "mutated")
	verdict.RequireHeader(t, "authorization", "Bearer secret-token-123")
	verdict.RequireHeader(t, "x-api-key", "Bearer secret-token-123")
}

// A missing credential resolves through the payload's failStrategy, never
// through an ext_proc processing error: the zero value fails closed (the CRD
// defaults it to Block, and a payload that skipped defaulting must too),
// Allow forwards unmodified.
func TestScenario_MissingSecretFailStrategy(t *testing.T) {
	t.Run("zero value blocks with 403", func(t *testing.T) {
		verdict := newInjectHarness(t, injectPayload).Run(t, injectRequest())
		verdict.RequireBlocked(t, 403)
		if verdict.Err != nil {
			t.Fatalf("failStrategy must resolve the failure, got processing error: %v", verdict.Err)
		}
	})
	t.Run("Allow passes through", func(t *testing.T) {
		payload := `{
			"failStrategy": "Allow",
			"credentialRef": {"secret": {"name": "api-cred", "namespace": "test-ns"}},
			"apiKey": {"valueTemplate": "Bearer {{ .Token }}"}
		}`
		verdict := newInjectHarness(t, payload).Run(t, injectRequest())
		if verdict.Err != nil {
			t.Fatalf("Process: %v", verdict.Err)
		}
		if verdict.Kind != enginetest.VerdictPassthrough {
			t.Fatalf("verdict = %s, want the request forwarded unmodified", verdict.Kind)
		}
	})
}

func TestScenario_ApiKeyRequestListExtensions(t *testing.T) {
	payload := `{
		"credentialRef": {"secret": {"name": "api-cred", "namespace": "test-ns"}},
		"apiKey": {
			"targetHeaders": {"cel": "lists.range(2).map(i, 'x-key-' + string(i))"},
			"value": {"cel": "[header.name, token].reverse().join(':')"}
		}
	}`
	h := newInjectHarness(t, payload, apiKeySecret("test-ns", "api-cred", "example"))
	v := h.Run(t, injectRequest())
	v.RequireOutcome(t, "mutated")
	v.RequireHeader(t, "x-key-0", "example:x-key-0")
	v.RequireHeader(t, "x-key-1", "example:x-key-1")
}

func TestScenario_ApiKeyRegexSelectorAndValue(t *testing.T) {
	payload := `{
		"credentialRef": {"secret": {"name": "api-cred", "namespace": "test-ns"}},
		"apiKey": {
			"targetHeaders": {"cel": "request.headers.filter(name, regex.extract(name, '^x-api-key-[0-9]+$').hasValue())"},
			"value": {"cel": "regex.replace(token, '^key:(.+)$', r'Bearer \\1')"}
		}
	}`
	h := newInjectHarness(t, payload, apiKeySecret("test-ns", "api-cred", "key:example"))
	v := h.Run(t, injectRequest().Header("x-api-key-1", "old").Header("x-api-key-other", "keep"))
	v.RequireOutcome(t, "mutated")
	v.RequireHeader(t, "x-api-key-1", "Bearer example")
	if got := v.RequestHeaderValues("x-api-key-other"); len(got) != 0 {
		t.Fatalf("unexpected mutation of unselected header: %v", got)
	}
}

func TestScenario_ApiKeyHeaderSelectorFetchesOnceAndTouchesOnlySelectedHeaders(t *testing.T) {
	provider := credentialtest.NewAPIKeyProvider(t, "provider-token")
	payload := `{
		"credentialRef": {"credentialProvider": {"name": "provider"}},
		"apiKey": {
			"targetHeaders": {"cel": "request.headers.filter(name, name.startsWith('x-token-'))"},
			"value": {"template": "Bearer {{ .Token }}"}
		}
	}`
	h := newInjectHarnessWithDeps(
		t,
		payload,
		tokentransform.Deps{ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil)},
	)
	verdict := h.Run(t, injectRequest().
		SandboxToken("request-1", "sandbox-access-token", "sandbox-client").
		Header("x-token-a", "caller-a").
		Header("x-token-b", "caller-b").
		Header("x-other", "keep"))

	verdict.RequireOutcome(t, "mutated")
	verdict.RequireHeader(t, "x-token-a", "Bearer provider-token")
	verdict.RequireHeader(t, "x-token-b", "Bearer provider-token")
	if got := verdict.RequestHeaderValues("x-other"); len(got) != 0 {
		t.Fatalf("x-other mutations = %v, want none", got)
	}
	if got := provider.Calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want 1 for both selected headers", got)
	}
}

func TestScenario_ApiKeyPlaceholderSelectorRewritesEveryOriginalPlaceholder(t *testing.T) {
	provider := credentialtest.NewAPIKeyProvider(t, "provider-token")
	payload := `{
		"credentialRef": {"credentialProvider": {"name": "provider"}},
		"apiKey": {
			"targetHeaders": {"cel": "request.headers.filter(name, request.headers[name] == '${AGENTIO_TOKEN}')"},
			"value": {"template": "Bearer {{ .Token }}"}
		}
	}`
	h := newInjectHarnessWithDeps(
		t,
		payload,
		tokentransform.Deps{ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil)},
	)
	verdict := h.Run(t, injectRequest().
		SandboxToken("request-1", "sandbox-access-token", "sandbox-client").
		Header("authorization", "${AGENTIO_TOKEN}").
		Header("x-unknown-at-config-time", "${AGENTIO_TOKEN}").
		Header("x-other", "keep"))

	verdict.RequireOutcome(t, "mutated")
	verdict.RequireHeader(t, "authorization", "Bearer provider-token")
	verdict.RequireHeader(t, "x-unknown-at-config-time", "Bearer provider-token")
	if got := verdict.RequestHeaderValues("x-other"); len(got) != 0 {
		t.Fatalf("x-other mutations = %v, want none", got)
	}
	if got := provider.Calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want 1 for every placeholder target", got)
	}
}

func TestScenario_ApiKeySelectorWithNoTargetsSkipsProviderWithoutPeerToken(t *testing.T) {
	provider := credentialtest.NewErrorProvider(t, 500, "unreachable")
	payload := `{
		"credentialRef": {"credentialProvider": {"name": "provider"}},
		"apiKey": {
			"targetHeaders": {"cel": "request.headers.filter(name, name.startsWith('x-token-'))"},
			"value": {"value": "unused"}
		}
	}`
	h := newInjectHarnessWithDeps(
		t,
		payload,
		tokentransform.Deps{ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil)},
	)
	verdict := h.Run(t, injectRequest().Header("x-other", "keep"))

	verdict.RequirePassthrough(t)
	if len(verdict.RequestHeaderOps) != 0 {
		t.Fatalf("mutations = %+v, want none", verdict.RequestHeaderOps)
	}
	if got := provider.Calls.Load(); got != 0 {
		t.Fatalf("provider calls = %d, want 0 when selector has no targets", got)
	}
}

func TestScenario_ApiKeyHeaderValueFailureIsAtomicUnderAllow(t *testing.T) {
	provider := credentialtest.NewAPIKeyProvider(t, "provider-token")
	payload := `{
		"failStrategy": "Allow",
		"credentialRef": {"credentialProvider": {"name": "provider"}},
		"apiKey": {
			"targetHeaders": {"names": ["x-first", "x-second"]},
			"value": {"template": "{{ if eq .Header.Name \"x-second\" }}{{ fail \"second header failed\" }}{{ else }}first{{ end }}"}
		}
	}`
	h := newInjectHarnessWithDeps(
		t,
		payload,
		tokentransform.Deps{ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil)},
	)
	verdict := h.Run(t, injectRequest().
		SandboxToken("request-1", "sandbox-access-token", "sandbox-client"))

	verdict.RequirePassthrough(t)
	if len(verdict.RequestHeaderOps) != 0 {
		t.Fatalf("mutations = %+v, want no partial x-first mutation", verdict.RequestHeaderOps)
	}
	if got := provider.Calls.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want 1 before value rendering fails", got)
	}
}

func TestScenario_ApiKeyDuplicateDynamicTargetFailsBeforeProviderFetch(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failStrategy string
		blocked      bool
	}{
		{name: "Allow continues", failStrategy: "Allow"},
		{name: "Block stops", failStrategy: "Block", blocked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := credentialtest.NewAPIKeyProvider(t, "provider-token")
			payload := `{
				"failStrategy": "` + tc.failStrategy + `",
				"credentialRef": {"credentialProvider": {"name": "provider"}},
				"apiKey": {
					"targetHeaders": {"cel": "['x-token', 'X-Token']"},
					"value": {"value": "replacement"}
				}
			}`
			h := newInjectHarnessWithDeps(
				t,
				payload,
				tokentransform.Deps{ProviderSource: tokentransform.NewProviderSource(provider.Client(), nil)},
			)
			verdict := h.Run(t, injectRequest().
				SandboxToken("request-1", "sandbox-access-token", "sandbox-client").
				Header("x-token", "caller"))

			if tc.blocked {
				verdict.RequireBlocked(t, 403)
			} else {
				verdict.RequirePassthrough(t)
			}
			if len(verdict.RequestHeaderOps) != 0 {
				t.Fatalf("mutations = %+v, want none", verdict.RequestHeaderOps)
			}
			if got := provider.Calls.Load(); got != 0 {
				t.Fatalf("provider calls = %d, want 0 before duplicate target failure", got)
			}
		})
	}
}
