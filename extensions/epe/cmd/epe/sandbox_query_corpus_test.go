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
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"istio.io/istio/pkg/test"
	corev1 "k8s.io/api/core/v1"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/profilestore"
	"github.com/openkruise/agentio/extensions/epe/pkg/store"
	xdsstore "github.com/openkruise/agentio/extensions/epe/pkg/store/xds"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/wiring"
	"github.com/openkruise/agentio/pkg/demandcache"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/xdsclient"
)

type corpusClient struct {
	binding *sandboxv1.GetSandboxResponse
	policy  *sandboxv1.GetSandboxPolicyResponse
	reads   int
}

func (c *corpusClient) GetSandbox(
	context.Context,
	*sandboxv1.GetSandboxRequest,
	...grpc.CallOption,
) (*sandboxv1.GetSandboxResponse, error) {
	return c.binding, nil
}

func (c *corpusClient) GetSandboxPolicy(
	_ context.Context,
	req *sandboxv1.GetSandboxPolicyRequest,
	_ ...grpc.CallOption,
) (*sandboxv1.GetSandboxPolicyResponse, error) {
	c.reads++
	if c.policy == nil || req.InstanceUid != c.binding.Binding.InstanceUid ||
		req.PolicyRevision != c.binding.Binding.PolicyRevision {
		return nil, errors.New("unexpected Sandbox policy request")
	}
	return c.policy, nil
}

// Porter consumes the same two RPC responses in discovery/query_corpus.rs.
func TestSandboxQueryWireCorpus(t *testing.T) {
	test.SetForTest(t, &features.SandboxMode, true)
	regs, err := wiring.BuildValidationFilters()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../../extensions/porter/tests/query_fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name    string
		Binding []byte
		Policy  []byte
		Expect  struct {
			Outcome     string
			UID         string
			Code        string
			InstanceUID string `json:"instance_uid"`
			Profile     bool
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty corpus")
	}
	conn, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			rpc := &corpusClient{binding: &sandboxv1.GetSandboxResponse{}}
			if err := proto.Unmarshal(c.Binding, rpc.binding); err != nil {
				t.Fatal(err)
			}
			if c.Policy != nil {
				rpc.policy = &sandboxv1.GetSandboxPolicyResponse{}
				if err := proto.Unmarshal(c.Policy, rpc.policy); err != nil {
					t.Fatal(err)
				}
			}
			matcher := profilestore.NewXDSStore()
			stop := t.Context().Done()
			source := xdsstore.NewProfileSource(matcher.ObserveAdmission, stop)
			q := xdsstore.NewSandboxQuery(rpc, source, regs)
			client, err := xdsclient.New(
				conn,
				xdsclient.Config{
					Node:    &core.Node{Id: "epe-corpus"},
					Watches: []xdsclient.Watch{q.PolicyWatch()},
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			native, err := xdsstore.NewCached(client, demandcache.Config{})
			if err != nil {
				t.Fatal(err)
			}
			native.UseSandboxQuery(q)
			opts := krt.WithStop(stop)
			profiles := source.Collection(krt.NewStaticCollection[*corev1.ConfigMap](nil, nil, opts), opts)
			reg := matcher.RegisterCollection(profiles, native.AcquireProfileReferences)
			t.Cleanup(reg.UnregisterHandler)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if !reg.WaitUntilSynced(ctx.Done()) {
				t.Fatal("profile collection did not sync")
			}
			subj := subject.Subject{
				Workload: subject.Workload{
					UID:                       "host-uid",
					Namespace:                 "ns",
					Name:                      "host",
					SecurityProfileReferences: []string{},
				},
			}
			if c.Expect.Outcome == "not_found" {
				subj.Sandbox = &subject.Sandbox{UID: "missing"}
			}
			result, err := matcher.ResolveProfiles(ctx, subj)
			switch c.Expect.Outcome {
			case "value":
				binding := rpc.binding.GetBinding()
				if err != nil || binding.GetUid() != c.Expect.UID || binding.GetInstanceUid() != c.Expect.InstanceUID ||
					(len(result) != 0) != c.Expect.Profile {
					t.Fatalf("binding %v, profiles %v, error %v", binding, result, err)
				}
				if c.Expect.Profile && (len(result) != 1 || result[0].Meta.SandboxUID != binding.Uid) {
					t.Fatalf("unexpected admitted profile %v", result)
				}
			case "not_found":
				var missing *store.MissingResource
				if !errors.As(err, &missing) {
					t.Fatalf("expected missing binding, got %v", err)
				}
			case "error":
				if status.Code(err).String() != c.Expect.Code {
					t.Fatalf("expected %s, got %v", c.Expect.Code, err)
				}
			default:
				t.Fatalf("unknown outcome %q", c.Expect.Outcome)
			}
			if (rpc.reads != 0) != (rpc.policy != nil) {
				t.Fatalf("unexpected policy RPC count %d", rpc.reads)
			}
		})
	}
}
