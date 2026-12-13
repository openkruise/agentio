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

package debug

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	extensions "github.com/openkruise/agentio/api/extensions/v1"
	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	security "github.com/openkruise/agentio/api/security/v1"
	workload "github.com/openkruise/agentio/api/workload/v1"
	"github.com/openkruise/agentio/pkg/diagnosis"
	"github.com/openkruise/agentio/pkg/model"
)

type testSource string

func (s testSource) Lookup(model.ResourceKey) (model.SourceIdentity, bool) {
	return model.SourceIdentity{UID: string(s)}, true
}

func TestPublishedSandboxSnapshot(t *testing.T) {
	const podUID = "cluster//Pod/demo/runner"
	wrap := func(msg proto.Message) *anypb.Any {
		t.Helper()
		v, err := anypb.New(msg)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	shared := &security.SecurityProfile{
		Name: "platform-guard",
		Uid:  "policy-uid",
		PolicyJson: []byte(
			`{"rules":[{"name":"block-upload","match":[{"domains":["api.example.com"],"methods":["POST"],"paths":[{"type":"Exact","value":"/upload"}]}],"actions":{"block":{}}}]}`,
		),
	}
	inline := &security.SecurityProfile{
		Name:      "inline",
		Namespace: "demo",
		Uid:       "source-uid",
		TcpPolicy: &security.TCPPolicy{Rules: []*security.TCPRule{{}}},
		SniPolicy: &security.SNIPolicy{Rules: []*security.SniRule{{}}},
		PolicyJson: []byte(
			`{"rules":[{"name":"tag-request","match":[{"domains":["api.example.com"]}],"actions":{"headerManipulation":{"set":[{"name":"x-tag","value":"private-value"}]}}}]}`,
		),
	}
	binding := &extensions.PolicyReference{
		TypeUrl:   model.SecurityProfileType,
		Resources: []*extensions.PolicyResourceReference{{Name: "global/platform-guard", Uid: shared.Uid}},
	}
	sb := &sandboxv1.Sandbox{
		Uid:        "kruise:sb",
		Attester:   &sandboxv1.Sandbox_Attester{WorkloadUid: podUID},
		Extensions: []*anypb.Any{wrap(inline)},
	}
	entries := []model.Resource{
		{
			Key:     model.ResourceKey{TypeURL: model.SandboxType, Name: sb.Uid},
			Value:   wrap(sb),
			Aliases: []string{"demo/sb"},
			Facts: model.ResourceFacts{
				SourceIdentity: model.SourceIdentity{UID: inline.Uid},
				Sandbox:        &model.SandboxResourceFacts{AttesterWorkloadUID: podUID},
			},
		},
		{
			Key:   model.ResourceKey{TypeURL: model.SecurityProfileType, Name: "global/platform-guard"},
			Value: wrap(shared),
		},
	}
	w, err := model.NewResource(
		model.ResourceKey{TypeURL: model.AddressType, Name: podUID},
		"",
		model.WorkloadContents(
			&workload.Workload{Uid: podUID, Name: "runner", Namespace: "demo"},
			[]*workload.Extension{{Name: "security-profile-reference", Config: wrap(binding)}},
		),
		nil,
		model.ResourceFacts{Workload: &model.WorkloadResourceFacts{WorkloadUID: podUID}},
	)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := model.NewResourceSet(append(entries, w))
	if err != nil {
		t.Fatal(err)
	}
	for count := 0; count <= 2; count++ {
		resources := []model.Resource{w, entries[1]}
		for i := 0; i < count; i++ {
			named := proto.CloneOf(sb)
			named.Uid = fmt.Sprintf("sandbox-%d", i)
			other := entries[0]
			other.Key.Name = named.Uid
			other.Value = wrap(named)
			other.Aliases = []string{"demo/" + named.Uid}
			resources = append(resources, other)
		}
		publication, err := model.NewResourceSet(resources)
		if err != nil {
			t.Fatal(err)
		}
		pod, err := inspectPod(publication, nil, "demo", "runner", podUID)
		if err != nil || pod.State != "published" || len(pod.Sandboxes) != count || len(pod.Policies) != count+1 ||
			pod.Policies[0].SandboxUID != "" {
			t.Fatalf("workload with %d bindings: %+v, %v", count, pod, err)
		}
		for i, binding := range pod.Sandboxes {
			if binding.Namespace != "demo" || binding.Name != binding.UID ||
				pod.Policies[i+1].SandboxUID != binding.UID {
				t.Fatalf("invalid inline policy ownership: %+v", pod)
			}
		}
		recreated, err := inspectPod(publication, testSource("replacement"), "demo", "runner", podUID)
		if err != nil || len(recreated.Sandboxes) != 0 || len(recreated.Policies) != 1 {
			t.Fatalf("obsolete binding in %+v: %v", recreated, err)
		}
	}
	sources := Sources{
		ClusterID:     "cluster",
		SandboxSource: testSource(inline.Uid),
		Snapshot:      func() model.ResourceSet { return snap },
	}
	h := NewHandler(sources, nil, nil, "system")
	for _, tc := range []struct {
		target string
		name   string
		want   diagnosis.Publication
	}{
		{"workload", "runner", diagnosis.Publication{State: "published", Sandboxes: 1}},
		{"", "sb", diagnosis.Publication{State: "published", WorkloadName: "runner", WorkloadNamespace: "demo", InlineRules: 3}},
	} {
		path := SandboxPath + "?view=summary&namespace=demo&target=" + tc.target + "&name=" + tc.name + "&name=absent"
		rec := serveDebugRequest(h, http.MethodGet, path, "127.0.0.1:41000", nil)
		var got map[string]diagnosis.Publication
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got[tc.name] != tc.want ||
			got["absent"].State != "unpublished" || strings.Contains(rec.Body.String(), "policies") {
			t.Errorf("summary for %s: %s, %v", tc.name, rec.Body, err)
		}
	}
	sources.SandboxSource = testSource("replacement")
	if summary, err := publicationSummary(snap, sources, "demo", "runner", "workload"); err != nil ||
		summary.Sandboxes != 0 {
		t.Errorf("stale binding: %+v %v", summary, err)
	}
	report, err := inspectSandbox(snap, testSource(inline.Uid), "demo", "sb")
	if err != nil || report.State != "published" || len(report.Policies) != 2 ||
		report.Policies[0].Kind != "GlobalSecurityProfile" ||
		report.Policies[1].Kind != "Sandbox" {
		t.Fatalf("unexpected publication: %+v, %v", report, err)
	}
	for i, expected := range []*security.SecurityProfile{shared, inline} {
		var raw security.SecurityProfile
		if err := proto.Unmarshal(report.Policies[i].Value, &raw); err != nil || !proto.Equal(&raw, expected) {
			t.Fatalf("policy %d lost its published input: %v", i, err)
		}
	}
	replaced, err := inspectSandbox(snap, testSource("new-uid"), "demo", "sb")
	if err != nil || replaced.State != "sourceChanged" || len(replaced.Policies) != 0 {
		t.Fatalf("recreated Sandbox inherited old policy: %+v, %v", replaced, err)
	}
	missing, err := readPolicyRef(
		snap,
		model.SecurityProfileType,
		&extensions.PolicyResourceReference{Name: "global/platform-guard"},
	)
	if err != nil || missing.Available {
		t.Fatalf("missing bound body accepted: %+v %v", missing, err)
	}
}

func TestTrafficPolicyReferenceSource(t *testing.T) {
	for _, tc := range []struct {
		published string
		kind      string
		namespace string
		source    string
	}{
		{"namespaces/demo/trafficPolicies/network", "TrafficPolicy", "demo", "namespaced/demo/network"},
		{"trafficPolicies/network", "GlobalTrafficPolicy", "", "global/network"},
	} {
		t.Run(tc.published, func(t *testing.T) {
			p, err := readPolicyRef(
				model.ResourceSet{},
				model.TrafficPolicyType,
				&extensions.PolicyResourceReference{Name: tc.published},
			)
			if err != nil || p.Kind != tc.kind || p.Namespace != tc.namespace || p.Name != "network" {
				t.Fatalf("source reference = %+v, %v", p, err)
			}
			keys := sandboxFailureKeys(diagnosis.Snapshot{Policies: []diagnosis.Resource{p}})
			if !slices.Contains(keys, "TrafficPolicy/"+tc.source) ||
				!slices.Contains(keys, "TrafficPolicyResource/"+tc.published) {
				t.Fatalf("wrong source keys: %v", keys)
			}
		})
	}
}

func TestSandboxSnapshotAccess(t *testing.T) {
	fixture := newConfigDebugFixture(t, nil, true)
	sources := fixture.sources
	sources.Snapshot = func() model.ResourceSet { return model.ResourceSet{} }
	for _, tc := range []struct {
		account string
		method  string
		want    int
	}{
		{"debug-reader", "GET", http.StatusForbidden}, {"agentio-admin", "GET", http.StatusOK}, {"agentio-admin", "POST", http.StatusMethodNotAllowed},
	} {
		peer := configDebugAuthorizedPeer("agentio-system")
		peer.Kubernetes.ServiceAccount = tc.account
		h := NewHandler(sources, fixture.compiler, &configDebugTestAuthenticator{peer: peer}, "agentio-system")
		req := httptest.NewRequest(tc.method, SandboxPath+"?namespace=demo&name=sb", nil)
		req.Header.Set("Authorization", "Bearer test-token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d %s", tc.account, tc.method, w.Code, w.Body.String())
		}
	}
}

func TestUnpublishedSandboxUsesSourceUIDForFailureKeys(t *testing.T) {
	fixture := newConfigDebugFixture(t, nil, true)
	sources := fixture.sources
	sources.Snapshot = func() model.ResourceSet { return model.ResourceSet{} }
	sources.SandboxUIDForName = func(ns, name string) string {
		if ns != "demo" || name != "sb" {
			t.Fatalf("unexpected Sandbox lookup: %s/%s", ns, name)
		}
		return "kruise:delivery"
	}
	h := NewHandler(sources, fixture.compiler, nil, "agentio-system")
	w := serveDebugRequest(h, http.MethodGet, SandboxPath+"?namespace=demo&name=sb", "127.0.0.1:41000", nil)
	var report diagnosis.Snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || report.State != "unpublished" ||
		!slices.Contains(sandboxFailureKeys(report), "Sandbox/kruise:delivery") {
		t.Fatalf("unexpected response: %d %+v", w.Code, report)
	}
}
