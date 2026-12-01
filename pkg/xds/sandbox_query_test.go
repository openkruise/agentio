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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/pkg/metrics"
	"github.com/openkruise/agentio/pkg/model"
)

type sandboxTestLookup struct {
	binding func(context.Context, model.ClientScope, string) (*sandboxv1.SandboxBinding, error)
	policy  func(context.Context, model.ClientScope, string, string) (*sandboxv1.GetSandboxPolicyResponse, error)
}

func (l sandboxTestLookup) LookupSandbox(ctx context.Context, scope model.ClientScope, name string) (*sandboxv1.SandboxBinding, error) {
	return l.binding(ctx, scope, name)
}

func (l sandboxTestLookup) LookupSandboxPolicy(ctx context.Context, scope model.ClientScope, uid, revision string) (*sandboxv1.GetSandboxPolicyResponse, error) {
	return l.policy(ctx, scope, uid, revision)
}

func sandboxTestScope(scope model.ClientScope) PeerScopeFunc {
	return func(model.PeerIdentity) (model.ClientScope, error) {
		return scope, nil
	}
}

func TestSandboxBindingAndPolicyQueries(t *testing.T) {
	scope := gatewayScope()
	srv := newTestServer(t, ztunnelScope(), nil, nil).server
	peer := model.PeerIdentity{AttestedBy: "test-query"}
	srv.authenticator = fakeAuthenticator{caller: peer}
	resolveScope := func(got model.PeerIdentity) (model.ClientScope, error) {
		if got != peer {
			return model.ClientScope{}, fmt.Errorf("unknown peer: %v", got)
		}
		return scope, nil
	}
	binding := &sandboxv1.SandboxBinding{Uid: "one", InstanceUid: "instance-1", WorkloadUid: "host", PolicyRevision: "r1"}
	policy := &sandboxv1.GetSandboxPolicyResponse{PolicyRevision: "r1"}
	var sourceErr error
	var bindings, policies int
	lookup := sandboxTestLookup{
		binding: func(_ context.Context, got model.ClientScope, name string) (*sandboxv1.SandboxBinding, error) {
			bindings++
			if got != scope || name != "ns/one" {
				t.Fatalf("binding lookup scope=%+v name=%q", got, name)
			}
			return binding, sourceErr
		},
		policy: func(_ context.Context, got model.ClientScope, uid, revision string) (*sandboxv1.GetSandboxPolicyResponse, error) {
			policies++
			if got != scope || uid != "instance-1" || revision != "r1" {
				t.Fatalf("policy lookup scope=%+v uid=%q revision=%q", got, uid, revision)
			}
			return policy, sourceErr
		},
	}
	query := srv.SandboxQuery(resolveScope, lookup, time.Minute)
	req := &sandboxv1.GetSandboxRequest{Name: "ns/one"}
	policyReq := &sandboxv1.GetSandboxPolicyRequest{InstanceUid: "instance-1", PolicyRevision: "r1"}
	r, err := query.GetSandbox(t.Context(), req)
	if err != nil || !proto.Equal(r.GetBinding(), binding) || policies != 0 {
		t.Fatalf("GetSandbox = %v, %v; policy reads=%d", r, err, policies)
	}
	binding = nil
	r, err = query.GetSandbox(t.Context(), req)
	if err != nil || r.Binding != nil || bindings != 2 {
		t.Fatalf("deleted Sandbox = %v, %v; binding reads=%d", r, err, bindings)
	}
	rules, err := query.GetSandboxPolicy(t.Context(), policyReq)
	if err != nil || rules.GetPolicyRevision() != "r1" || rules.GetCacheTtl().AsDuration() != time.Minute || policy.CacheTtl != nil {
		t.Fatalf("policy response=%v cached=%v err=%v", rules, policy, err)
	}
	for _, remaining := range []time.Duration{0, time.Second, time.Hour} {
		policy.CacheTtl = durationpb.New(remaining)
		rules, err = query.GetSandboxPolicy(t.Context(), policyReq)
		if err != nil || rules.GetCacheTtl().AsDuration() != min(remaining, time.Minute) || policy.CacheTtl.AsDuration() != remaining {
			t.Fatalf("remaining TTL %v: response=%v cached=%v err=%v", remaining, rules, policy, err)
		}
	}
	policy.PolicyRevision = "r2"
	if _, err := query.GetSandboxPolicy(t.Context(), policyReq); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("superseded revision = %v", err)
	}
	policy = nil
	if _, err := query.GetSandboxPolicy(t.Context(), policyReq); status.Code(err) != codes.NotFound {
		t.Fatalf("missing instance = %v", err)
	}
	sourceErr = errors.New("backend offline")
	check := func(want codes.Code) {
		t.Helper()
		_, a := query.GetSandbox(t.Context(), req)
		_, b := query.GetSandboxPolicy(t.Context(), policyReq)
		if status.Code(a) != want || status.Code(b) != want {
			t.Fatalf("binding=%v policy=%v want %s", a, b, want)
		}
	}
	check(codes.Unavailable)
	sourceErr = context.Canceled
	check(codes.Canceled)
	bindingReads, policyReads := bindings, policies
	req.Name, policyReq.InstanceUid = "*", ""
	check(codes.InvalidArgument)
	req.Name, policyReq.InstanceUid = "ns/one", "instance-1"
	scope = ztunnelScope()
	check(codes.PermissionDenied)
	scope = gatewayScope()
	srv.authenticator = fakeAuthenticator{caller: model.PeerIdentity{AttestedBy: model.AttestationKubernetes}}
	check(codes.PermissionDenied)
	srv.authenticator = fakeAuthenticator{err: errors.New("expired token")}
	check(codes.Unauthenticated)
	if bindingReads != bindings || policyReads != policies {
		t.Fatalf("invalid or unauthorized queries reached source: bindings=%d policies=%d", bindings, policies)
	}
}

func TestSandboxQueryUnaryAdmission(t *testing.T) {
	previousMetrics := metrics.Default
	registry := metrics.NewRegistry()
	metrics.Default = registry
	t.Cleanup(func() { metrics.Default = previousMetrics })

	server := newTestServer(t, gatewayScope(), nil, nil)
	config := defaultFlowControlConfig(1, 0)
	config.unaryConcurrency = 1
	config.admissionWait = 10 * time.Millisecond
	server.server.flow = newFlowController(config)
	authenticator := &countingAuthenticator{caller: model.PeerIdentity{AttestedBy: model.AttestationKubernetes}}
	server.server.authenticator = authenticator
	lookup := sandboxTestLookup{binding: func(context.Context, model.ClientScope, string) (*sandboxv1.SandboxBinding, error) {
		return &sandboxv1.SandboxBinding{Uid: "one", InstanceUid: "v1"}, nil
	}}
	q := server.server.SandboxQuery(sandboxTestScope(server.scope), lookup, 0)
	req := &sandboxv1.GetSandboxRequest{Name: "one"}

	server.server.flow.unarySlots <- struct{}{}
	_, err := q.GetSandbox(t.Context(), req)
	if status.Code(err) != codes.ResourceExhausted || !strings.Contains(err.Error(), "unary admission") {
		t.Fatalf("saturated unary admission = %v, want ResourceExhausted", err)
	}
	if authenticator.calls != 0 {
		t.Fatal("unary overload reached authentication")
	}
	requireSandboxCounter(t, registry, "agentio_xds_request_rejections_total", 1)
	requireSandboxCounter(t, registry, `agentio_sandbox_queries_total{method="GetSandbox"}`, 1)

	// A canceled caller surfaces its own context error, not the pool limit.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := q.GetSandbox(ctx, req); status.Code(err) != codes.Canceled {
		t.Fatalf("canceled unary admission = %v, want Canceled", err)
	}

	<-server.server.flow.unarySlots
	if _, err := q.GetSandbox(t.Context(), &sandboxv1.GetSandboxRequest{Name: "*"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid name after admission = %v", err)
	}
	// A rejected lookup must release the only slot for the next request.
	r, err := q.GetSandbox(t.Context(), req)
	if err != nil || r.GetBinding().GetUid() != "one" || r.GetBinding().GetInstanceUid() != "v1" {
		t.Fatal(r, err)
	}
	if len(server.server.flow.unarySlots) != 0 {
		t.Fatal("unary admission leaked its slot")
	}
	requireSandboxCounter(t, registry, "agentio_xds_request_rejections_total", 2)
	if _, err := q.GetSandboxPolicy(t.Context(), &sandboxv1.GetSandboxPolicyRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty policy identifier = %v", err)
	}
	requireSandboxCounter(t, registry, `agentio_sandbox_queries_total{method="GetSandbox"}`, 4)
	requireSandboxCounter(t, registry, `agentio_sandbox_query_duration_seconds_count{method="GetSandbox"}`, 4)
	requireSandboxCounter(t, registry, `agentio_sandbox_queries_total{method="GetSandboxPolicy"}`, 1)
	requireSandboxCounter(t, registry, `agentio_sandbox_query_duration_seconds_count{method="GetSandboxPolicy"}`, 1)
}

func requireSandboxCounter(t *testing.T, registry *metrics.Registry, name string, want uint64) {
	t.Helper()
	recorder := httptest.NewRecorder()
	registry.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	line := fmt.Sprintf("%s %d", name, want)
	for candidate := range strings.SplitSeq(recorder.Body.String(), "\n") {
		if strings.TrimSpace(candidate) == line {
			return
		}
	}
	t.Fatalf("missing metric line %q", line)
}
