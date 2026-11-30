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
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"testing"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"istio.io/istio/pkg/test"
	corev1 "k8s.io/api/core/v1"

	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	xdsstore "github.com/openkruise/agentio/extensions/epe/pkg/store/xds"
	"github.com/openkruise/agentio/extensions/epe/pkg/wiring"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/xdsclient"
)

type corpusClient struct{ response *sandboxv1.GetSandboxResponse }

func (c corpusClient) GetSandbox(
	context.Context,
	*sandboxv1.GetSandboxRequest,
	...grpc.CallOption,
) (*sandboxv1.GetSandboxResponse, error) {
	return c.response, nil
}

type corpusExpect struct {
	Outcome  string `json:"outcome"`
	UID      string `json:"uid"`
	Version  string `json:"version"`
	Profile  bool   `json:"profile"`
	Deferred bool   `json:"deferred"`
}

type corpusCase struct {
	Name     string       `json:"name"`
	Response string       `json:"response"`
	Expect   corpusExpect `json:"expect"`
}

// Porter consumes the same responses in discovery/query_corpus.rs.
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
	var cases []corpusCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty corpus")
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			body, err := base64.StdEncoding.DecodeString(c.Response)
			if err != nil {
				t.Fatal(err)
			}
			response := &sandboxv1.GetSandboxResponse{}
			if err := proto.Unmarshal(body, response); err != nil {
				t.Fatal(err)
			}
			if response.Version != c.Expect.Version {
				t.Fatalf("version = %q, want %q", response.Version, c.Expect.Version)
			}
			query := sandboxQuery(corpusClient{response}, &core.Node{Id: "epe-corpus"})
			uid, payload, _, err := query(t.Context(), "ignored")
			switch c.Expect.Outcome {
			case "value":
				if uid != c.Expect.UID {
					t.Fatalf("uid = %q, want %q", uid, c.Expect.UID)
				}
			case "not_found":
				if err != nil || payload != nil {
					t.Fatalf("absent case: %v %v", payload, err)
				}
				return
			case "error":
				if !c.Expect.Deferred {
					if err == nil {
						t.Fatal("expected transport rejection")
					}
					return
				}
			default:
				t.Fatalf("unknown outcome %q", c.Expect.Outcome)
			}
			if err != nil || payload == nil {
				t.Fatalf("expected Sandbox payload, got %v, %v", payload, err)
			}

			stop := t.Context().Done()
			source := xdsstore.NewProfileSource(nil, stop)
			watches := source.Watches(regs)
			index := slices.IndexFunc(watches, func(w xdsclient.Watch) bool { return w.TypeURL == model.SandboxType })
			if index < 0 {
				t.Fatal("missing Sandbox watch")
			}
			watch := watches[index]
			value, err := watch.Transform(payload)
			if c.Expect.Deferred {
				if err == nil {
					t.Fatal("Sandbox watch accepted a corrupt profile")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			watch.OnChange(uid, &xdsclient.Resource{Value: value}, nil)
			opts := krt.WithStop(stop)
			profiles := source.Collection(krt.NewStaticCollection[*corev1.ConfigMap](nil, nil, opts), opts)
			if !profiles.WaitUntilSynced(stop) {
				t.Fatal("profile collection did not sync")
			}
			admitted := profiles.List()
			if c.Expect.Profile {
				if len(admitted) != 1 || admitted[0].Meta.SandboxUID != uid || admitted[0].CompileError != "" {
					t.Fatalf("expected an admitted profile for %q, got %v", uid, admitted)
				}
			} else if len(admitted) != 0 {
				t.Fatalf("expected no inline profile, got %v", admitted)
			}
		})
	}
}
