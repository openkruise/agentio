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
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/pkg/metrics"
	"github.com/openkruise/agentio/pkg/model"
)

// SandboxLookup reads the live binding separately from the policy owned by an immutable instance.
// A nil result means the requested Sandbox or instance does not exist. An existing instance
// with no inline rules returns a non-nil policy with empty extensions.
// A policy's optional CacheTtl limits further reuse to its remaining lifetime.
type SandboxLookup interface {
	LookupSandbox(ctx context.Context, scope model.ClientScope, name string) (*sandboxv1.SandboxBinding, error)
	LookupSandboxPolicy(ctx context.Context, scope model.ClientScope, instanceUID, revision string) (*sandboxv1.GetSandboxPolicyResponse, error)
}

type sandboxQuery struct {
	sandboxv1.UnimplementedSandboxQueryServiceServer
	server       *Server
	resolveScope PeerScopeFunc
	lookup       SandboxLookup
	ttl          time.Duration
}

// SandboxQuery serves authenticated binding and policy reads. Only policy responses have a TTL.
func (s *Server) SandboxQuery(resolveScope PeerScopeFunc, lookup SandboxLookup, ttl time.Duration) sandboxv1.SandboxQueryServiceServer {
	return &sandboxQuery{server: s, resolveScope: resolveScope, lookup: lookup, ttl: ttl}
}

func (q *sandboxQuery) GetSandbox(
	ctx context.Context,
	req *sandboxv1.GetSandboxRequest,
) (*sandboxv1.GetSandboxResponse, error) {
	defer metrics.Default.StartSandboxQuery(metrics.GetSandbox).Finish()
	scope, release, err := q.beginQuery(ctx, req.GetName())
	if err != nil {
		return nil, err
	}
	defer release()

	binding, err := q.lookup.LookupSandbox(ctx, scope, req.Name)
	if err != nil {
		return nil, sandboxLookupError(err)
	}
	if binding != nil && (binding.Uid == "" || binding.InstanceUid == "") {
		return nil, status.Error(codes.FailedPrecondition, "Sandbox binding has no canonical UID or instance UID")
	}
	return &sandboxv1.GetSandboxResponse{Binding: binding}, nil
}

func (q *sandboxQuery) GetSandboxPolicy(
	ctx context.Context,
	req *sandboxv1.GetSandboxPolicyRequest,
) (*sandboxv1.GetSandboxPolicyResponse, error) {
	defer metrics.Default.StartSandboxQuery(metrics.GetSandboxPolicy).Finish()
	scope, release, err := q.beginQuery(ctx, req.GetInstanceUid())
	if err != nil {
		return nil, err
	}
	defer release()

	policy, err := q.lookup.LookupSandboxPolicy(ctx, scope, req.InstanceUid, req.PolicyRevision)
	if err != nil {
		return nil, sandboxLookupError(err)
	}
	if policy == nil {
		return nil, status.Error(codes.NotFound, "Sandbox instance no longer exists")
	}
	if req.PolicyRevision != "" && policy.PolicyRevision != req.PolicyRevision {
		return nil, status.Error(codes.FailedPrecondition, "Sandbox policy revision changed")
	}
	ttl := q.ttl
	if policy.CacheTtl != nil {
		ttl = min(ttl, policy.CacheTtl.AsDuration())
	}
	return &sandboxv1.GetSandboxPolicyResponse{
		Extensions:     policy.Extensions,
		PolicyRevision: policy.PolicyRevision,
		CacheTtl:       durationpb.New(ttl),
	}, nil
}

// beginQuery holds the unary admission slot until the caller finishes its lookup.
func (q *sandboxQuery) beginQuery(ctx context.Context, key string) (model.ClientScope, func(), error) {
	if !q.server.ready() {
		return model.ClientScope{}, nil, status.Error(codes.Unavailable, "server is not ready")
	}
	release, err := q.server.flow.admitUnary(ctx)
	if err != nil {
		metrics.Default.RecordXDSRequestRejection()
		return model.ClientScope{}, nil, err
	}
	scope, err := q.authorizeQuery(ctx, key)
	if err != nil {
		release()
		return model.ClientScope{}, nil, err
	}
	return scope, release, nil
}

func (q *sandboxQuery) authorizeQuery(ctx context.Context, key string) (model.ClientScope, error) {
	peer, err := q.server.authenticate(ctx)
	if err != nil {
		return model.ClientScope{}, err
	}
	if key == "" || key == "*" {
		return model.ClientScope{}, status.Error(codes.InvalidArgument, "an exact Sandbox identifier is required")
	}
	scope, err := checkedClientScope(waitForScope(ctx, func() (model.ClientScope, error) {
		return q.resolveScope(peer)
	}))
	if err != nil {
		return model.ClientScope{}, err
	}
	switch scope.Class {
	case model.ClientEgressGateway, model.ClientAgentioEgress, model.ClientEPE:
		return scope, nil
	default:
		return model.ClientScope{}, status.Error(codes.PermissionDenied, "Sandbox queries require a gateway or EPE identity")
	}
}

func sandboxLookupError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Errorf(codes.Unavailable, "read Sandbox: %v", err)
}
