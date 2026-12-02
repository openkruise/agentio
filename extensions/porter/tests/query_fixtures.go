//go:build ignore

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

// Generate the cross-language Sandbox binding and policy wire corpus using the real Go
// compiler. Rust (src/discovery/query_corpus.rs) and Go (EPE adapter tests)
// consume the same file and must reach identical outcomes.
//
// Regenerate: go run ./extensions/porter/tests/query_fixtures.go extensions/porter/tests/query_fixtures.json
package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"time"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/pkg/compiler"
	"github.com/openkruise/agentio/pkg/model"
)

type expect struct {
	Outcome     string `json:"outcome"`
	Code        string `json:"code,omitempty"`
	UID         string `json:"uid,omitempty"`
	InstanceUID string `json:"instance_uid,omitempty"`
	Profile     bool   `json:"profile"`
	// Deferred marks rejections that happen after transport validation: the Go
	// adapter delivers the body and the profile decode fails downstream, while
	// Rust compiles the view inside the query path and rejects immediately.
	Deferred bool `json:"deferred,omitempty"`
}

type fixture struct {
	Name    string `json:"name"`
	Binding string `json:"binding"`
	Policy  string `json:"policy,omitempty"`
	Expect  expect `json:"expect"`
}

func mustMarshal(response proto.Message) string {
	body, err := proto.Marshal(response)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(body)
}

func compiled(uid string) *sandboxv1.Sandbox {
	spec := agents.SecurityProfileSpec{
		Rules: []agents.SecurityRule{{
			Name: "http-0",
			Match: []agents.RuleMatch{{
				Domains: []string{"api.example.com"},
				Ports:   []int32{443},
				Schemes: []string{"https"},
			}},
			Actions: agents.SecurityRuleActions{
				HeaderManipulation: &agents.HeaderManipulationAction{
					Set: []agents.HeaderValue{{Name: "x-bench", Value: "1"}},
				},
			},
		}},
	}
	payload, err := compiler.CompileSandboxPayload(model.Sandbox{
		UID:            uid,
		Name:           uid,
		Namespace:      "bench",
		SourceIdentity: model.SourceIdentity{UID: "src-" + uid},
		Attester:       &model.Attester{WorkloadUID: "host-uid"},
		Policies:       &model.SandboxPolicies{SecurityProfile: &spec},
	})
	if err != nil {
		panic(err)
	}
	return payload
}

func main() {
	present := &sandboxv1.Sandbox{Uid: "kruise:bench-1"}
	withProfile := compiled("kruise:bench-2")
	withUnknown := compiled("kruise:bench-4")
	withUnknown.Extensions = append([]*anypb.Any{{
		TypeUrl: "type.googleapis.com/example.FuturePolicy",
		Value:   []byte{0x08, 0x01},
	}}, withUnknown.Extensions...)
	corrupt := compiled("kruise:bench-3")
	for _, extension := range corrupt.Extensions {
		if extension.TypeUrl == model.SecurityProfileType {
			extension.Value = []byte{0xff, 0xff, 0xff, 0xff}
		}
	}
	binding := func(uid, instance, revision string) string {
		return mustMarshal(&sandboxv1.GetSandboxResponse{Binding: &sandboxv1.SandboxBinding{
			Uid:            uid,
			InstanceUid:    instance,
			WorkloadUid:    "host-uid",
			PolicyRevision: revision,
		}})
	}
	policy := func(value *sandboxv1.Sandbox, revision string, ttl *durationpb.Duration) string {
		return mustMarshal(&sandboxv1.GetSandboxPolicyResponse{
			Extensions:     value.Extensions,
			PolicyRevision: revision,
			CacheTtl:       ttl,
		})
	}
	ttl := durationpb.New(10 * time.Second)
	known := binding(present.Uid, "instance-1", "r1")
	withRules := binding(withProfile.Uid, "src-"+withProfile.Uid, "r2")
	fixtures := []fixture{
		{"present", known, policy(present, "r1", ttl), expect{Outcome: "value", UID: present.Uid, InstanceUID: "instance-1"}},
		{"present-with-profile", withRules, policy(withProfile, "r2", ttl),
			expect{Outcome: "value", UID: withProfile.Uid, InstanceUID: "src-" + withProfile.Uid, Profile: true}},
		{"unknown-extension-with-profile", binding(withUnknown.Uid, "src-"+withUnknown.Uid, ""), policy(withUnknown, "", ttl),
			expect{Outcome: "value", UID: withUnknown.Uid, InstanceUID: "src-" + withUnknown.Uid, Profile: true}},
		{"absent", mustMarshal(&sandboxv1.GetSandboxResponse{}), "", expect{Outcome: "not_found"}},
		{"zero-ttl", known, policy(present, "r1", durationpb.New(0)), expect{Outcome: "value", UID: present.Uid, InstanceUID: "instance-1"}},
		{"negative-ttl", known, policy(present, "r1", durationpb.New(-time.Second)), expect{Outcome: "error", Code: "DataLoss"}},
		{"overflow-ttl", known, policy(present, "r1", &durationpb.Duration{Seconds: 315_576_000_001}), expect{Outcome: "error", Code: "DataLoss"}},
		{"empty-uid", binding("", "instance-1", ""), "", expect{Outcome: "error", Code: "DataLoss"}},
		{"empty-instance-uid", binding(present.Uid, "", ""), "", expect{Outcome: "error", Code: "DataLoss"}},
		{"superseded-policy", known, policy(present, "r2", ttl), expect{Outcome: "error", Code: "FailedPrecondition"}},
		{"corrupt-profile", binding(corrupt.Uid, "src-"+corrupt.Uid, "r3"), policy(corrupt, "r3", ttl),
			expect{Outcome: "error", Code: "DataLoss", Deferred: true}},
	}
	output, err := json.Marshal(fixtures)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[1], output, 0644); err != nil {
		panic(err)
	}
}
