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

package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/xds"
)

func policyRow(instanceUID string) *model.Sandbox {
	return &model.Sandbox{UID: "vm:one", SourceIdentity: model.SourceIdentity{UID: instanceUID}}
}

func TestCachingSandboxLookupMergesConcurrentPolicyReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		var calls atomic.Int32
		source := sandboxSourceFuncs{policy: func(_ context.Context, _ model.ClientScope, instanceUID string) (*model.Sandbox, string, error) {
			calls.Add(1)
			<-gate
			return policyRow(instanceUID), "v1", nil
		}}
		lookup := newSandboxLookup(source, time.Minute)
		scope := model.ClientScope{Class: model.ClientEPE}
		for range 32 {
			go func() {
				policy, err := lookup.LookupSandboxPolicy(t.Context(), scope, "one", "v1")
				if err != nil || policy.GetPolicyRevision() != "v1" {
					t.Error(policy, err)
				}
			}()
		}
		synctest.Wait()
		close(gate)
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			t.Fatalf("concurrent policy reads = %d, want 1", got)
		}
	})
}

func TestCachingSandboxLookupFetchOutlivesInitiator(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		var calls atomic.Int32
		source := sandboxSourceFuncs{policy: func(ctx context.Context, _ model.ClientScope, instanceUID string) (*model.Sandbox, string, error) {
			calls.Add(1)
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, "", ctx.Err()
			}
			return policyRow(instanceUID), "v1", nil
		}}
		lookup := newSandboxLookup(source, time.Minute)
		scope := model.ClientScope{Class: model.ClientEPE}
		initCtx, cancel := context.WithCancel(t.Context())
		initDone := make(chan error, 1)
		go func() {
			_, err := lookup.LookupSandboxPolicy(initCtx, scope, "one", "")
			initDone <- err
		}()
		synctest.Wait()
		cancel()
		var policy *sandboxv1.GetSandboxPolicyResponse
		var err error
		go func() {
			policy, err = lookup.LookupSandboxPolicy(t.Context(), scope, "one", "")
		}()
		synctest.Wait()
		select {
		case err := <-initDone:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("canceled caller returned %v", err)
			}
		default:
			t.Error("canceled caller still waiting for source")
		}
		close(gate)
		synctest.Wait()
		if err != nil || policy.GetPolicyRevision() != "v1" {
			t.Fatal(policy, err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("source reads = %d, want 1", got)
		}
	})
}

func TestCachingSandboxLookupRefreshesAfterTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		source := sandboxSourceFuncs{policy: func(_ context.Context, _ model.ClientScope, instanceUID string) (*model.Sandbox, string, error) {
			calls++
			return policyRow(instanceUID), fmt.Sprint(calls), nil
		}}
		lookup := newSandboxLookup(source, time.Minute)
		scope := model.ClientScope{Class: model.ClientEPE}
		first, err := lookup.LookupSandboxPolicy(t.Context(), scope, "one", "")
		if err != nil || first.GetPolicyRevision() != "1" || first.GetCacheTtl().AsDuration() != time.Minute {
			t.Fatal(first, err)
		}
		time.Sleep(59 * time.Second)
		hit, err := lookup.LookupSandboxPolicy(t.Context(), scope, "one", "")
		if err != nil || hit.GetPolicyRevision() != "1" || hit.GetCacheTtl().AsDuration() != time.Second || calls != 1 {
			t.Fatal(hit, calls, err)
		}
		if first.CacheTtl.AsDuration() != time.Minute {
			t.Fatal("cache hit changed the first response")
		}
		time.Sleep(time.Second)
		policy, err := lookup.LookupSandboxPolicy(t.Context(), scope, "one", "")
		if err != nil || policy.GetPolicyRevision() != "2" || policy.GetCacheTtl().AsDuration() != time.Minute || calls != 2 {
			t.Fatal(policy, calls, err)
		}
	})
}

func TestCachingSandboxLookupBoundsDetachedReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		var calls atomic.Int32
		source := sandboxSourceFuncs{policy: func(context.Context, model.ClientScope, string) (*model.Sandbox, string, error) {
			calls.Add(1)
			<-gate
			return nil, "", nil
		}}
		lookup := newSandboxLookup(source, time.Minute)
		scope := model.ClientScope{Class: model.ClientEPE}
		ctx, cancel := context.WithCancel(t.Context())
		for i := range xds.SandboxQueryConcurrency {
			go func() {
				if _, err := lookup.LookupSandboxPolicy(ctx, scope, fmt.Sprint(i), ""); !errors.Is(err, context.Canceled) {
					t.Errorf("canceled lookup %d: %v", i, err)
				}
			}()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if _, err := lookup.LookupSandboxPolicy(t.Context(), scope, "next", ""); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("new instance during saturation: %v", err)
		}
		close(gate)
		synctest.Wait()
		if _, err := lookup.LookupSandboxPolicy(t.Context(), scope, "next", ""); err != nil {
			t.Fatal(err)
		}
		if got := calls.Load(); got != xds.SandboxQueryConcurrency+1 {
			t.Fatalf("source reads = %d, want %d", got, xds.SandboxQueryConcurrency+1)
		}
	})
}

func TestCachingSandboxLookupIsolatesScopesInstancesAndRevisions(t *testing.T) {
	var revision, returned string
	calls := 0
	source := sandboxSourceFuncs{policy: func(_ context.Context, scope model.ClientScope, instanceUID string) (*model.Sandbox, string, error) {
		calls++
		returned = scope.GatewayKey + "/" + instanceUID + "/" + revision
		return policyRow(instanceUID), revision, nil
	}}
	lookup := newSandboxLookup(source, time.Hour)
	scope := model.ClientScope{Class: model.ClientEgressGateway}
	for _, tc := range []struct {
		gateway  string
		instance string
		revision string
	}{
		{"team/a", "one", "v1"}, {"team/b", "one", "v1"}, {"team/a", "two", "v1"}, {"team/a", "one", "v2"},
	} {
		scope.GatewayKey = tc.gateway
		revision = tc.revision
		returned = ""
		for range 2 {
			policy, err := lookup.LookupSandboxPolicy(t.Context(), scope, tc.instance, tc.revision)
			if err != nil || policy.GetPolicyRevision() != tc.revision {
				t.Fatal(tc, policy, err)
			}
		}
		if want := tc.gateway + "/" + tc.instance + "/" + tc.revision; returned != want {
			t.Fatalf("source observed %q, want %q", returned, want)
		}
	}
	if calls != 4 {
		t.Fatalf("source reads = %d, want 4", calls)
	}
}

func TestCachingSandboxLookupBoundsOneTimeInstances(t *testing.T) {
	calls := 0
	source := sandboxSourceFuncs{policy: func(_ context.Context, _ model.ClientScope, instanceUID string) (*model.Sandbox, string, error) {
		calls++
		return policyRow(instanceUID), "", nil
	}}
	lookup := newSandboxLookup(source, time.Hour)
	scope := model.ClientScope{Class: model.ClientEPE}
	for i := range sandboxLookupMaxEntries + 1 {
		if _, err := lookup.LookupSandboxPolicy(t.Context(), scope, fmt.Sprint(i), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lookup.LookupSandboxPolicy(t.Context(), scope, "0", ""); err != nil {
		t.Fatal(err)
	}
	if calls != sandboxLookupMaxEntries+2 {
		t.Fatalf("earliest policy still cached after %d distinct instances", sandboxLookupMaxEntries+1)
	}
}

func TestCachingSandboxLookupRetriesAbsentFailedAndMismatchedPolicy(t *testing.T) {
	calls := 0
	var row *model.Sandbox
	revision := "v1"
	var sourceErr error
	source := sandboxSourceFuncs{policy: func(context.Context, model.ClientScope, string) (*model.Sandbox, string, error) {
		calls++
		return row, revision, sourceErr
	}}
	lookup := newSandboxLookup(source, time.Minute)
	scope := model.ClientScope{Class: model.ClientEPE}
	read := func() (*sandboxv1.GetSandboxPolicyResponse, error) {
		return lookup.LookupSandboxPolicy(t.Context(), scope, "one", "v2")
	}
	if policy, err := read(); policy != nil || err != nil {
		t.Fatal(policy, err)
	}
	sourceErr = errors.New("database connection lost")
	if _, err := read(); !errors.Is(err, sourceErr) {
		t.Fatal(err)
	}
	sourceErr = nil
	row = policyRow("one")
	if _, err := read(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("mismatched revision: %v", err)
	}
	revision = "v2"
	row.Policies = &model.SandboxPolicies{InputError: "invalid rule"}
	if _, err := read(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("invalid policy: %v", err)
	}
	row.Policies = nil
	for range 2 {
		policy, err := read()
		if err != nil || policy.GetPolicyRevision() != revision || len(policy.Extensions) != 0 {
			t.Fatal(policy, err)
		}
	}
	if calls != 5 {
		t.Fatalf("policy reads = %d, want 5", calls)
	}
}

func TestCachingSandboxLookupNonPositiveTTLReadsFresh(t *testing.T) {
	calls := 0
	source := sandboxSourceFuncs{policy: func(_ context.Context, _ model.ClientScope, instanceUID string) (*model.Sandbox, string, error) {
		calls++
		return policyRow(instanceUID), "", nil
	}}
	for _, ttl := range []time.Duration{0, -time.Second} {
		lookup := newSandboxLookup(source, ttl)
		for range 2 {
			policy, err := lookup.LookupSandboxPolicy(t.Context(), model.ClientScope{Class: model.ClientEPE}, "one", "")
			if err != nil || policy == nil || policy.GetCacheTtl() != nil {
				t.Fatal(policy, err)
			}
		}
	}
	if calls != 4 {
		t.Fatalf("non-positive TTL source reads = %d, want 4", calls)
	}
}
