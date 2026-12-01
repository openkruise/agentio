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

package xds

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/extensions/epe/pkg/store"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/xdsclient"
)

const sandboxPolicyType = "type.googleapis.com/agentio.sandbox.GetSandboxPolicyResponse"

// SandboxQuery combines fresh host reads with the existing TTL-limited policy leases.
type SandboxQuery struct {
	client sandboxv1.SandboxQueryServiceClient
	source *ProfileSource
	regs   []filter.Registration
}

func NewSandboxQuery(client sandboxv1.SandboxQueryServiceClient, source *ProfileSource, regs []filter.Registration) *SandboxQuery {
	return &SandboxQuery{client: client, source: source, regs: regs}
}

// UseSandboxQuery selects RPC policy resolution when configuring the store.
func (s *Store) UseSandboxQuery(q *SandboxQuery) { s.sandboxRPC = q }

// A connection that starts after reassignment must not join an older binding read.
func (q *SandboxQuery) binding(ctx context.Context, name string) (*sandboxv1.SandboxBinding, error) {
	reply, err := q.client.GetSandbox(ctx, &sandboxv1.GetSandboxRequest{Name: name})
	if err != nil {
		return nil, err
	}
	binding := reply.GetBinding()
	if binding != nil && (binding.Uid == "" || binding.InstanceUid == "") {
		return nil, status.Error(codes.DataLoss, "Sandbox binding requires canonical and instance UIDs")
	}
	return binding, nil
}

// The immutable instance owns its canonical UID. Include that UID so a cold
// admission can bind the compiled HTTP profile without retaining a host binding.
func sandboxPolicyName(b *sandboxv1.SandboxBinding) string {
	return url.PathEscape(b.InstanceUid) + "/" + url.PathEscape(b.PolicyRevision) + "/" + url.PathEscape(b.Uid)
}

func sandboxPolicyTarget(name string) (*sandboxv1.GetSandboxPolicyRequest, string, error) {
	fields := strings.SplitN(name, "/", 3)
	if len(fields) != 3 {
		return nil, "", fmt.Errorf("invalid Sandbox policy key %q", name)
	}
	for i, field := range fields {
		value, err := url.PathUnescape(field)
		if err != nil {
			return nil, "", err
		}
		fields[i] = value
	}
	return &sandboxv1.GetSandboxPolicyRequest{InstanceUid: fields[0], PolicyRevision: fields[1]}, fields[2], nil
}

// Read fetches one exact policy. Its TTL controls reuse separately from its contents.
func (q *SandboxQuery) Read(ctx context.Context, name string) (proto.Message, time.Duration, error) {
	req, _, err := sandboxPolicyTarget(name)
	if err != nil {
		return nil, 0, err
	}
	policy, err := q.client.GetSandboxPolicy(ctx, req, grpc.MaxCallRecvMsgSize(math.MaxInt32))
	if err != nil {
		return nil, 0, err
	}
	if req.PolicyRevision != "" && req.PolicyRevision != policy.PolicyRevision {
		return nil, 0, status.Error(codes.FailedPrecondition, "Sandbox policy revision changed")
	}
	if err := policy.CacheTtl.CheckValid(); err != nil || policy.CacheTtl.AsDuration() < 0 {
		return nil, 0, status.Errorf(codes.DataLoss, "invalid Sandbox policy cache TTL %v", policy.CacheTtl)
	}
	// A changing TTL alone does not warrant recompiling or republishing the rules.
	body := &sandboxv1.GetSandboxPolicyResponse{Extensions: policy.Extensions, PolicyRevision: policy.PolicyRevision}
	return body, policy.CacheTtl.AsDuration(), nil
}

// Compile binds policy from Read to its Sandbox and asynchronous EPE admission key.
func (q *SandboxQuery) Compile(name string, body proto.Message) (any, error) {
	_, uid, err := sandboxPolicyTarget(name)
	if err != nil {
		return nil, err
	}
	policy := body.(*sandboxv1.GetSandboxPolicyResponse)
	result, err := compileSandboxProfiles(uid, "", policy.Extensions, q.regs)
	if err != nil {
		return nil, status.Errorf(codes.DataLoss, "invalid Sandbox policy: %v", err)
	}
	if result.profile != nil {
		result.profile.Meta.SandboxPolicyKey = name
		result.profile.Meta.AdmissionRevision = q.source.revision.Add(1)
	}
	return result, nil
}

// PolicyWatch publishes admitted policies into the same input-aware collection used by ADS.
func (q *SandboxQuery) PolicyWatch() xdsclient.Watch {
	return xdsclient.Watch{
		TypeURL:  sandboxPolicyType,
		Query:    q,
		OnChange: func(name string, current *xdsclient.Resource, err error) { q.source.changed(name, true, current, err) },
	}
}

func (s *Store) acquireRPCProfiles(
	ctx context.Context,
	subj subject.Subject,
	name string,
) ([]*securityprofile.Meta, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	binding, err := s.sandboxRPC.binding(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if binding == nil {
		if subj.Sandbox != nil {
			return nil, nil, &store.MissingResource{Key: store.Key{Type: store.Sandbox, Name: name}}
		}
		return s.acquireADSProfiles(ctx, subj, "")
	}
	if subj.Sandbox != nil && binding.Uid != name {
		return nil, nil, fmt.Errorf("Sandbox %q resolved to %q", name, binding.Uid)
	}
	if subj.Workload.UID == "" || binding.WorkloadUid != subj.Workload.UID {
		return nil, nil, fmt.Errorf("Sandbox %q is not hosted by workload %q", binding.Uid, subj.Workload.UID)
	}
	if binding.WorkloadInstance != "" && binding.WorkloadInstance != subj.Workload.Instance {
		return nil, nil, fmt.Errorf("Sandbox %q is not hosted by workload instance %q", binding.Uid, subj.Workload.Instance)
	}
	policy, releasePolicy, err := s.cache.Get(ctx, sandboxPolicyType, sandboxPolicyName(binding))
	if err != nil {
		return nil, nil, err
	}
	refs, releaseShared, err := s.acquireADSProfiles(ctx, subj, "")
	if err != nil {
		releasePolicy()
		return nil, nil, err
	}
	if profile := policy.Value.(*sandboxProfiles).profile; profile != nil {
		refs = append(refs, &profile.Meta)
	}
	return refs, func() {
		releaseShared()
		releasePolicy()
	}, nil
}
