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

package charts_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/config"
)

func TestLLMAuditCombinesGeneratedAndNativeChains(t *testing.T) {
	const native = `bodyProcessing:
  filterChains:
    - name: native-chat
      matcher:
        hosts: [api.openai.com]
        paths: [/v1/chat/completions]
      parser: {llm: {protocol: openai-chat-completions}}
      filters:
        - audit: {format: {json: {request_id: "%REQ(X-REQUEST-ID)%"}}}
    - name: native-default
      matcher: {hosts: null}
      parser: {llm: {}}
      filters:
        - audit: {format: {json: {path: "%PATH%"}}}
`
	const rules = `- protocol: openai-chat-completions
  matches:
    - hosts: [api.openai.com, llm.example.com]
      paths: [/v1/chat/completions]
    - hosts: [proxy.example.com]
      paths: [/internal/chat]
`

	nativeConfig, err := config.ApplyAgentioConfig(native, &configv1.AgentioConfig{})
	if err != nil {
		t.Fatal(err)
	}
	nativeChains := nativeConfig.GetBodyProcessing().GetFields()["filterChains"].GetListValue().GetValues()
	nativeJSON, err := nativeConfig.GetBodyProcessing().MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	rulesJSON, err := yaml.YAMLToJSON([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	combined := []string{"native-chat", "llm-audit-0-0", "llm-audit-0-1", "native-default"}
	wantAuditFields := map[string]string{
		"logger":                               "llm-audit",
		"sandbox_id":                           "%FILTER_STATE(agentio.sandbox.id:PLAIN)%",
		"workload_name":                        "%FILTER_STATE(agentio.workload.name:PLAIN)%",
		"workload_namespace":                   "%FILTER_STATE(agentio.workload.namespace:PLAIN)%",
		"authority_for":                        "%REQ(:AUTHORITY)%",
		"path":                                 "%PATH%",
		"agentio.llm.protocol":                 "%EVENT(llm.protocol)%",
		"gen_ai.session.id":                    "%REQ(SESSION-ID?X-CLAUDE-CODE-SESSION-ID)%",
		"gen_ai.conversation.id":               "%EVENT(llm.conversationId)%",
		"agentio.llm.previous_response_id":     "%EVENT(llm.previousResponseId)%",
		"gen_ai.request.stream":                "%EVENT(llm.stream)%",
		"agentio.llm.question":                 "%EVENT(llm.question):8192%",
		"agentio.llm.answer":                   "%EVENT(llm.answer):8192%",
		"gen_ai.system_instructions":           "%EVENT(llm.systemInstructions):8192%",
		"gen_ai.input.messages":                "%EVENT(llm.request.messages):8192%",
		"gen_ai.output.messages":               "%EVENT(llm.response.messages):8192%",
		"agentio.llm.request_tool_refs":        "%EVENT(llm.request.toolCallRefs):2048%",
		"agentio.llm.response_tool_refs":       "%EVENT(llm.response.toolCallRefs):2048%",
		"gen_ai.usage.cache_read.input_tokens": "%EVENT(llm.usage.cachedInputTokens)%",
		"gen_ai.usage.reasoning.output_tokens": "%EVENT(llm.usage.reasoningTokens)%",
		"gen_ai.response.finish_reasons":       "%EVENT(llm.finishReasons)%",
		"agentio.llm.response_status":          "%EVENT(llm.status)%",
		"agentio.llm.incomplete_reason":        "%EVENT(llm.incompleteReason)%",
		"agentio.audit.request_status":         "%CAPTURE_STATUS(request)%",
		"agentio.audit.response_status":        "%CAPTURE_STATUS(response)%",
		"error.type":                           "%EVENT(llm.errorType)%",
	}
	for _, tc := range []struct {
		name      string
		nativeKey string
		enabled   bool
		want      []string
	}{
		{name: "default"},
		{name: "combined", nativeKey: "bodyProcessing", enabled: true, want: combined},
		{name: "protobuf field name", nativeKey: "body_processing", enabled: true, want: combined},
		{name: "disabled", nativeKey: "bodyProcessing", want: []string{"native-chat", "native-default"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--show-only", "templates/agentiod/configmaps.yaml"}
			if tc.nativeKey != "" {
				args = append(args,
					"--set-json", "agentiod.config.values."+tc.nativeKey+"="+string(nativeJSON),
					"--set-json", "llmAudit.rules="+string(rulesJSON),
					"--set", "llmAudit.enabled="+strconv.FormatBool(tc.enabled),
				)
			}
			manifest := renderAgentio(t, args...)
			document, _, _ := strings.Cut(manifest, "\n---")
			var cm corev1.ConfigMap
			if err := yaml.Unmarshal([]byte(document), &cm); err != nil {
				t.Fatal(err)
			}
			settings, err := config.ApplyAgentioConfig(cm.Data["config"], &configv1.AgentioConfig{})
			if err != nil {
				t.Fatal(err)
			}
			body := settings.GetBodyProcessing()
			if tc.want == nil {
				if body != nil {
					t.Fatalf("default settings enabled body processing: %v", body)
				}
				return
			}
			chains := body.GetFields()["filterChains"].GetListValue().GetValues()
			var names []string
			for _, value := range chains {
				names = append(names, value.GetStructValue().GetFields()["name"].GetStringValue())
			}
			if !slices.Equal(names, tc.want) {
				t.Fatalf("chain names = %v, want %v", names, tc.want)
			}
			if !proto.Equal(chains[0], nativeChains[0]) || !proto.Equal(chains[len(chains)-1], nativeChains[1]) {
				t.Fatal("rendering changed a native chain")
			}
			if tc.enabled {
				for i, match := range []struct {
					hosts []any
					path  string
				}{
					{[]any{"api.openai.com", "llm.example.com"}, "/v1/chat/completions"},
					{[]any{"proxy.example.com"}, "/internal/chat"},
				} {
					chain := chains[i+1].GetStructValue().GetFields()
					matcher, err := structpb.NewStruct(map[string]any{"hosts": match.hosts, "paths": []any{match.path}})
					if err != nil {
						t.Fatal(err)
					}
					llm := chain["parser"].GetStructValue().GetFields()["llm"].GetStructValue().GetFields()
					protocol := llm["protocol"].GetStringValue()
					if !proto.Equal(chain["matcher"].GetStructValue(), matcher) ||
						protocol != "openai-chat-completions" {
						t.Fatalf("generated chain for %v is incorrect: %v", match, chain)
					}
					filter := chain["filters"].GetListValue().GetValues()[0].GetStructValue().GetFields()["audit"]
					auditFormat := filter.GetStructValue().GetFields()["format"].GetStructValue().GetFields()
					format := auditFormat["json"].GetStructValue().GetFields()
					for key, want := range wantAuditFields {
						if got := format[key].GetStringValue(); got != want {
							t.Errorf("generated chain for %v logs %s as %q, want %q", match, key, got, want)
						}
					}
					if _, exists := format["acs.arms.service.feature"]; exists {
						t.Errorf("generated chain for %v still logs acs.arms.service.feature", match)
					}
				}
			}
		})
	}
}

func TestLLMAuditRequiresHostAndPath(t *testing.T) {
	requireRenderError(
		t,
		"llmAudit.rules[0].matches[0] requires nonempty hosts and paths lists",
		"--set-json",
		`llmAudit={"enabled":true,"rules":[{"protocol":"anthropic-messages","matches":[{"hosts":["api.anthropic.com"]}]}]}`,
	)
	requireRenderError(
		t,
		"llmAudit.rules[0].matches[0].hosts[1] must be a hostname",
		"--set-json",
		`llmAudit={"enabled":true,"rules":[{"protocol":"anthropic-messages","matches":[{"hosts":["ok.test","https://api.anthropic.com"],"paths":["/v1/messages"]}]}]}`,
	)
	requireRenderError(
		t,
		"llmAudit.rules[0].matches[0].paths[0] must be an absolute path",
		"--set-json",
		`llmAudit={"enabled":true,"rules":[{"protocol":"anthropic-messages","matches":[{"hosts":["*.example.com","[::1]"],"paths":["/v1/messages?beta=true"]}]}]}`,
	)
}
