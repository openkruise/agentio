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

package compiler

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
)

// compiledSandbox is the complete result shared by Sandbox delivery and the
// single-Sandbox Workload compatibility projection.
type compiledSandbox struct {
	Payload        *sandboxv1.Sandbox
	SNIPolicy      *extensionsv1.SniTrafficPolicy
	SourceIdentity model.SourceIdentity
}

func (s compiledSandbox) ResourceName() string { return s.Payload.Uid }

func (s compiledSandbox) Equals(other compiledSandbox) bool {
	return s.SourceIdentity == other.SourceIdentity &&
		proto.Equal(s.Payload, other.Payload) && proto.Equal(s.SNIPolicy, other.SNIPolicy)
}

type sandboxPolicyCompilation struct {
	input model.Sandbox
	value *compiledSandbox
}

func (p sandboxPolicyCompilation) ResourceName() string { return p.input.UID }

func (p sandboxPolicyCompilation) Equals(other sandboxPolicyCompilation) bool {
	return p.input.Equals(other.input)
}

func newCompiledSandboxes(
	inputs Inputs,
	failures *failureRecorder,
	options collectionOptions,
) krt.Collection[compiledSandbox] {
	// Moving a Sandbox only changes its binding. Keep the compiled rule bodies
	// across host changes.
	policyInputs := krt.NewCollection(inputs.Sandboxes, func(_ krt.HandlerContext, sandbox model.Sandbox) *model.Sandbox {
		sandbox.Attester = nil
		return &sandbox
	}, options("sandbox-policy-inputs")...)
	clearFailureOnSourceDelete(policyInputs, failures, "SandboxPolicies")
	policies := krt.NewCollection(policyInputs, func(ctx krt.HandlerContext, sandbox model.Sandbox) *sandboxPolicyCompilation {
		result, err := compileSandbox(sandbox)
		currentInput := func() bool {
			current := policyInputs.GetKey(sandbox.UID)
			return current != nil && current.Equals(sandbox)
		}
		if err != nil {
			failures.recordIf("SandboxPolicies", sandbox.UID, err, currentInput)
			ctx.DiscardResult()
			return nil
		}
		failures.clearIf("SandboxPolicies", sandbox.UID, currentInput)
		return &sandboxPolicyCompilation{input: sandbox, value: result}
	}, options("compiled-sandbox-policies")...)

	return krt.NewCollection(inputs.Sandboxes, func(ctx krt.HandlerContext, sandbox model.Sandbox) *compiledSandbox {
		policy := krt.FetchOne(ctx, policies, krt.FilterKey(sandbox.UID))
		attester := sandbox.Attester
		sandbox.Attester = nil
		if policy == nil || !policy.input.Equals(sandbox) {
			// Keep the previous complete ADS result while the new input is pending
			// or invalid. Publication checks its original host and instance.
			ctx.DiscardResult()
			return nil
		}
		result := *policy.value
		result.Payload = &sandboxv1.Sandbox{Uid: sandbox.UID, Extensions: policy.value.Payload.Extensions}
		if attester != nil {
			result.Payload.Attester = &sandboxv1.Sandbox_Attester{WorkloadUid: attester.WorkloadUID}
		}
		return &result
	}, options("compiled-sandboxes")...)
}

// CompileSandboxPayload compiles one external lookup through the same rules as the discovery graph.
func CompileSandboxPayload(sandbox model.Sandbox) (*sandboxv1.Sandbox, error) {
	if err := sandbox.Validate(); err != nil {
		return nil, err
	}
	result, err := compileSandbox(sandbox)
	if err != nil {
		return nil, err
	}
	return result.Payload, nil
}

func compileSandbox(sandbox model.Sandbox) (*compiledSandbox, error) {
	result := &compiledSandbox{
		Payload:        &sandboxv1.Sandbox{Uid: sandbox.UID},
		SourceIdentity: sandbox.SourceIdentity,
	}
	if sandbox.Attester != nil {
		result.Payload.Attester = &sandboxv1.Sandbox_Attester{WorkloadUid: sandbox.Attester.WorkloadUID}
	}

	if policies := sandbox.Policies; policies != nil {
		if policies.InputError != "" {
			return nil, fmt.Errorf("sandbox policies: %s", policies.InputError)
		}
		if spec := policies.SecurityProfile; spec != nil {
			sni, err := policy.CompileSNIRules(spec.Rules)
			if err != nil {
				return nil, fmt.Errorf("sandbox security rules: %w", err)
			}
			tcp, err := policy.CompileTCPRules(spec.TCPRules)
			if err != nil {
				return nil, fmt.Errorf("sandbox TCP rules: %w", err)
			}
			name := sandbox.Name
			if name == "" {
				name = sandbox.UID
			}
			payload, err := securityProfilePayload(&securityv1.SecurityProfile{
				Name:      name,
				Namespace: sandbox.Namespace,
				Uid:       sandbox.SourceIdentity.UID,
				SniPolicy: policy.ProjectSNIPolicy(sni),
				TcpPolicy: tcp,
			}, spec)
			if err != nil {
				return nil, err
			}
			body, err := marshalDeterministicAny(payload)
			if err != nil {
				return nil, err
			}
			result.SNIPolicy = sni
			if len(sni.GetRules()) > 0 {
				extension, err := marshalDeterministicAny(sni)
				if err != nil {
					return nil, err
				}
				result.Payload.Extensions = append(result.Payload.Extensions, extension)
			}
			result.Payload.Extensions = append(result.Payload.Extensions, body)
		}
	}
	return result, nil
}

func newSandboxResources(
	inputs krt.Collection[model.Sandbox],
	sandboxes krt.Collection[compiledSandbox],
	failures *failureRecorder,
	options collectionOptions,
) krt.Collection[model.Resource] {
	clearFailureOnSourceDelete(inputs, failures, "SandboxResource")
	return krt.NewCollection(inputs, func(ctx krt.HandlerContext, source model.Sandbox) *model.Resource {
		sandbox := krt.FetchOne(ctx, sandboxes, krt.FilterKey(source.UID))
		if sandbox == nil || sandbox.SourceIdentity.UID != source.SourceIdentity.UID {
			return nil
		}
		workloadUID := ""
		if source.Attester != nil {
			workloadUID = source.Attester.WorkloadUID
		}
		// Failed policy updates may retain a complete result, but cannot retain an obsolete binding.
		if sandbox.Payload.GetAttester().GetWorkloadUid() != workloadUID {
			return nil
		}
		currentInput := func() bool {
			current := inputs.GetKey(source.UID)
			return current != nil && current.Equals(source)
		}
		value, err := marshalDeterministicAny(sandbox.Payload)
		if err != nil {
			failures.recordIf("SandboxResource", sandbox.ResourceName(), err, currentInput)
			return nil
		}
		var aliases []string
		if source.Namespace != "" && source.Name != "" {
			aliases = []string{source.Namespace + "/" + source.Name}
		}
		resource, err := model.NewResource(
			model.ResourceKey{TypeURL: model.SandboxType, Name: sandbox.ResourceName()},
			"",
			model.Prebuilt(value),
			aliases,
			model.ResourceFacts{
				SourceIdentity: sandbox.SourceIdentity,
				Sandbox:        &model.SandboxResourceFacts{AttesterWorkloadUID: workloadUID},
			},
		)
		if err != nil {
			failures.recordIf("SandboxResource", sandbox.ResourceName(), err, currentInput)
			return nil
		}
		failures.clearIf("SandboxResource", sandbox.ResourceName(), currentInput)
		return &resource
	}, options("sandbox-resources")...)
}
