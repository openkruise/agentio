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

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"istio.io/istio/pkg/test"
	corev1 "k8s.io/api/core/v1"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/metrics"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/profilestore"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	xdsstore "github.com/openkruise/agentio/extensions/epe/pkg/store/xds"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/compiler"
	"github.com/openkruise/agentio/pkg/demandcache"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/xds"
	publication "github.com/openkruise/agentio/pkg/xds/store"
)

type queryPeer struct{}

func (queryPeer) Authenticate(ctx context.Context) (model.PeerIdentity, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	auth := md.Get("authorization")
	if len(auth) != 1 || auth[0] != "Bearer token" {
		return model.PeerIdentity{}, errors.New("bad credential")
	}
	return model.PeerIdentity{
		AttestedBy: model.AttestationKubernetes,
		Kubernetes: model.KubernetesPeer{
			Namespace:      "ns",
			ServiceAccount: "epe",
			WorkloadName:   "epe",
			WorkloadUID:    "epe-uid",
		},
	}, nil
}

type queryLookup struct {
	mu               sync.Mutex
	bindings         map[string]*sandboxv1.SandboxBinding
	policies         map[string]*sandboxv1.GetSandboxPolicyResponse
	bindingErr       error
	afterBindingRead func(context.Context)
	reads            atomic.Int64
	policyReads      atomic.Int64
}

func (l *queryLookup) LookupSandbox(
	ctx context.Context,
	_ model.ClientScope,
	name string,
) (*sandboxv1.SandboxBinding, error) {
	l.mu.Lock()
	binding, err := l.bindings[name], l.bindingErr
	after := l.afterBindingRead
	l.afterBindingRead = nil
	l.mu.Unlock()
	l.reads.Add(1)
	if after != nil {
		after(ctx)
	}
	return binding, err
}

func (l *queryLookup) LookupSandboxPolicy(
	_ context.Context,
	_ model.ClientScope,
	instance, revision string,
) (*sandboxv1.GetSandboxPolicyResponse, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.policyReads.Add(1)
	policy := l.policies[instance]
	if policy == nil {
		return nil, status.Error(codes.NotFound, "instance disappeared")
	}
	if revision != "" && revision != policy.PolicyRevision {
		return nil, status.Error(codes.FailedPrecondition, "policy revision changed")
	}
	return policy, nil
}

func TestEPEAcquiresInlinePolicyOverRPC(t *testing.T) {
	resolveScope := func(peer model.PeerIdentity) (model.ClientScope, error) {
		if peer.AttestedBy != model.AttestationKubernetes || peer.Kubernetes.WorkloadUID != "epe-uid" {
			return model.ClientScope{}, errors.New("unknown EPE")
		}
		return model.ClientScope{
			Class:       model.ClientEPE,
			Principal:   model.MustServiceAccountPrincipal("ns", "epe"),
			WorkloadUID: "epe",
			Source:      model.SourceRef{Registry: "test", Key: "epe"},
		}, nil
	}
	cp, err := xds.NewServer(
		queryPeer{},
		xds.ScopeFuncs{},
		publication.New(model.ResourceSet{}),
		func() bool { return true },
		1,
		nil,
		1,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cp.Close)
	lookup := &queryLookup{
		bindings: map[string]*sandboxv1.SandboxBinding{},
		policies: map[string]*sandboxv1.GetSandboxPolicyResponse{},
	}
	setBinding := func(instance, host, hostInstance, revision string) {
		t.Helper()
		binding := &sandboxv1.SandboxBinding{
			Uid:              "sandbox",
			InstanceUid:      instance,
			WorkloadUid:      host,
			WorkloadInstance: hostInstance,
			PolicyRevision:   revision,
		}
		lookup.mu.Lock()
		defer lookup.mu.Unlock()
		for _, name := range []string{"sandbox", "ns/work", "wrong-uid"} {
			lookup.bindings[name] = binding
		}
	}
	setPolicy := func(instance, revision string) {
		t.Helper()
		payload, err := compiler.CompileSandboxPayload(model.Sandbox{
			UID:            "sandbox",
			Name:           "inline",
			SourceIdentity: model.SourceIdentity{UID: instance},
			Policies: &model.SandboxPolicies{SecurityProfile: &agentsv1alpha1.SecurityProfileSpec{
				Rules: []agentsv1alpha1.SecurityRule{
					{Name: revision, Match: []agentsv1alpha1.RuleMatch{{Domains: []string{"example.net"}}}},
				},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		lookup.mu.Lock()
		defer lookup.mu.Unlock()
		lookup.policies[instance] = &sandboxv1.GetSandboxPolicyResponse{
			Extensions:     payload.Extensions,
			PolicyRevision: revision,
		}
	}
	setBinding("first", "work", "", "r1")
	setPolicy("first", "r1")
	g := grpc.NewServer()
	sandboxv1.RegisterSandboxQueryServiceServer(g, cp.SandboxQuery(resolveScope, lookup, time.Minute))
	srv := httptest.NewUnstartedServer(g)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	root, token := filepath.Join(dir, "root.pem"), filepath.Join(dir, "token")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	test.SetForTest(t, &features.SandboxMode, true)
	test.SetForTest(t, &metrics.Registry, prometheus.NewRegistry())
	test.SetForTest(t, securityProfileSource, "xds")
	test.SetForTest(t, sandboxSource, "rpc")
	test.SetForTest(t, xdsNodeID, "epe-node")
	test.SetForTest(t, xdsAddress, strings.TrimPrefix(srv.URL, "https://"))
	test.SetForTest(t, xdsTokenPath, token)
	test.SetForTest(t, xdsRootPath, root)
	matcher := profilestore.NewXDSStore()
	source := xdsstore.NewProfileSource(matcher.ObserveAdmission, t.Context().Done())
	_, s, conn, err := newEgressXDS(nil, source, demandcache.Config{MaxEntries: 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	opts := krt.WithStop(t.Context().Done())
	configMaps := krt.NewMutableCollection[*corev1.ConfigMap](nil, nil, opts)
	reg := matcher.RegisterCollection(source.Collection(configMaps.AsCollection(), opts), s.AcquireProfileReferences)
	t.Cleanup(reg.UnregisterHandler)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if !reg.WaitUntilSynced(ctx.Done()) {
		t.Fatal("policy collection did not sync")
	}
	subj := subject.Subject{
		Workload: subject.Workload{UID: "work", Namespace: "ns", Name: "work", SecurityProfileReferences: []string{}},
	}
	resolve := func(uid, wantInstance string, wantErr bool) *securityprofile.Profile {
		t.Helper()
		subj.Sandbox = nil
		if uid != "" {
			subj.Sandbox = &subject.Sandbox{UID: uid}
		}
		profiles, err := matcher.ResolveProfiles(ctx, subj)
		if (err != nil) != wantErr {
			t.Fatalf("resolve %q: %v", uid, err)
		}
		if wantInstance == "" {
			if len(profiles) != 0 {
				t.Fatalf("resolve %q: unexpected profiles: %v", uid, profiles)
			}
			return nil
		}
		if len(profiles) != 1 || profiles[0].Meta.Name != "inline" || profiles[0].Meta.SandboxUID != "sandbox" ||
			profiles[0].Meta.SourceIdentity.UID != wantInstance {
			t.Fatalf("resolve %q: expected instance %s, got %v", uid, wantInstance, profiles)
		}
		return profiles[0]
	}
	original := resolve("sandbox", "first", false)
	hot, alias := resolve("sandbox", "first", false), resolve("", "first", false)
	if hot != original || alias != original || original.Spec.Rules[0].Name != "r1" {
		t.Fatal("hot connections did not share the admitted instance policy")
	}
	if lookup.reads.Load() != 3 || lookup.policyReads.Load() != 1 {
		t.Fatalf("hot explicit/alias: binding %d, policy %d", lookup.reads.Load(), lookup.policyReads.Load())
	}
	resolve("wrong-uid", "", true)
	// A second HTTP request on the old tunnel must check the new host instance,
	// even when the WDS name, Sandbox instance, revision and cached policy match.
	subj.Workload.Instance = "workload/kubernetes/test/pod-1"
	setBinding("first", "work", subj.Workload.Instance, "r1")
	resolve("sandbox", "first", false)
	setBinding("first", "work", "workload/kubernetes/test/pod-2", "r1")
	resolve("sandbox", "", true)
	subj.Workload.Instance = ""
	resolve("", "", true)
	subj.Workload.Instance = "workload/kubernetes/test/pod-2"
	resolve("", "first", false)
	// Let a lookup that captured the old host reply after a later connection.
	captured, deliver := make(chan struct{}), make(chan struct{})
	lookup.mu.Lock()
	lookup.afterBindingRead = func(ctx context.Context) {
		close(captured)
		select {
		case <-deliver:
		case <-ctx.Done():
		}
	}
	lookup.mu.Unlock()
	oldSubject := subj
	oldSubject.Sandbox = &subject.Sandbox{UID: "sandbox"}
	old := make(chan error, 1)
	go func() {
		_, err := matcher.ResolveProfiles(ctx, oldSubject)
		old <- err
	}()
	select {
	case <-captured:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	setBinding("first", "other", "", "r1")
	_, migrationErr := matcher.ResolveProfiles(ctx, oldSubject)
	close(deliver)
	if migrationErr == nil || !strings.Contains(migrationErr.Error(), "not hosted") {
		t.Fatalf("connection during migration: %v", migrationErr)
	}
	if err := <-old; err != nil {
		t.Fatalf("connection established before migration: %v", err)
	}
	resolve("", "", true)
	if lookup.policyReads.Load() != 1 {
		t.Fatal("wrong host fetched a policy")
	}
	// Both revision and instance changes bypass a hot policy.
	setBinding("first", "work", "", "r2")
	resolve("sandbox", "", true)
	setPolicy("first", "r2")
	updated := resolve("sandbox", "first", false)
	if updated == original || updated.Spec.Rules[0].Name != "r2" {
		t.Fatal("new revision used previous rules")
	}
	setBinding("second", "work", "", "r2")
	resolve("", "", true) // The policy instance disappeared after the alias lookup.
	setPolicy("second", "r2")
	resolve("", "second", false)
	resolve("sandbox", "second", false)
	lookup.mu.Lock()
	delete(lookup.bindings, "sandbox")
	delete(lookup.bindings, "ns/work")
	lookup.mu.Unlock()
	resolve("sandbox", "", true)
	resolve("", "", false)
	setBinding("second", "work", "", "r2")
	resolve("", "second", false)
	lookup.mu.Lock()
	lookup.bindingErr = status.Error(codes.Unavailable, "lookup unavailable")
	lookup.mu.Unlock()
	resolve("sandbox", "", true)
	resolve("", "", true)
	if b, p := lookup.reads.Load(), lookup.policyReads.Load(); b != 21 || p != 5 {
		t.Fatalf("binding/policy reads = %d/%d, want 21/5", b, p)
	}
}
