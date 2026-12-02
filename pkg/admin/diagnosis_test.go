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

package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"
	"k8s.io/client-go/rest"

	security "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/diagnosis"
)

func snapshotResource(t *testing.T, kind, name, uid, rules string) diagnosis.Resource {
	t.Helper()
	b, err := proto.Marshal(&security.SecurityProfile{Name: name, Uid: uid, PolicyJson: []byte(rules)})
	if err != nil {
		t.Fatal(err)
	}
	return diagnosis.Resource{
		Reference: diagnosis.Reference{Kind: kind, Name: name, UID: uid, Available: true},
		Value:     b,
	}
}

func TestPinnedDiagnosis(t *testing.T) {
	var reads atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != diagnosis.SnapshotPath || r.URL.Query().Get("namespace") != "demo" ||
			r.URL.Query().Get("name") != "sb" {
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL)
		}
		version := reads.Add(1)
		shared := snapshotResource(
			t,
			"GlobalSecurityProfile",
			"platform",
			"guard",
			fmt.Sprintf(
				`{"rules":[{"name":"block-upload","match":[{"domains":["api.example.com"],"methods":["POST"],"paths":[{"type":"Exact","value":"/upload"}]}],"actions":{"block":{"statusCode":%d}}}]}`,
				402+version,
			),
		)
		inline := snapshotResource(
			t,
			"Sandbox",
			"sb",
			"sb-uid",
			`{"rules":[{"name":"tag-request","match":[{"domains":["api.example.com"]}],"actions":{"headerManipulation":{"set":[{"name":"x-tag","value":"private-value"}]}}}]}`,
		)
		snapshot := diagnosis.Snapshot{
			Sandbox: diagnosis.Sandbox{
				Namespace:       "demo",
				Name:            "sb",
				State:           "published",
				Replica:         "replica",
				SnapshotVersion: fmt.Sprint(version),
				UID:             "sb-uid",
			},
			Policies: []diagnosis.Resource{shared, inline},
		}
		if err := json.NewEncoder(w).Encode(snapshot); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	server, err := NewServer(
		t.Context(),
		&rest.Config{Host: upstream.URL},
		"test",
		"demo",
		"agentio-system",
		func(context.Context) (string, error) { return upstream.URL, nil },
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	h := server.Handler()
	call := func(method, name, body string, status int) json.RawMessage {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(
			w,
			httptest.NewRequest(
				method,
				"http://localhost/api/diagnosis?namespace=demo&name="+name,
				strings.NewReader(body),
			),
		)
		if w.Code != status {
			t.Fatalf("%s status %d: %s", method, w.Code, w.Body.String())
		}
		var result struct{ Data json.RawMessage }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.Data
	}
	open := func() sandboxReport {
		t.Helper()
		data := call("GET", "sb", "", 200)
		if strings.Contains(string(data), "private-value") || !strings.Contains(string(data), "[REDACTED]") {
			t.Fatal("unexpected public projection")
		}
		var report sandboxReport
		if err := json.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		if report.InspectionID == "" || report.Replica != "replica" || len(report.Policies) != 2 {
			t.Fatal("missing inspection metadata")
		}
		return report
	}
	flow := func(id, method string) string {
		return fmt.Sprintf(`{"inspectionID":%q,"method":%q,"url":"https://api.example.com/upload"}`, id, method)
	}
	trace := func(id, method string) httpTrace {
		t.Helper()
		data := call("POST", "sb", flow(id, method), 200)
		var out struct {
			InspectionID    string
			Replica         string
			SnapshotVersion string
			Trace           httpTrace
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		if out.InspectionID != id || out.Replica != "replica" || out.SnapshotVersion == "" {
			t.Fatalf("unidentified trace: %s", data)
		}
		return out.Trace
	}
	first := open()
	result := trace(first.InspectionID, "POST")
	if result.Status != 403 || len(result.Steps) != 2 || result.Steps[0].Outcome != "blocked" ||
		result.Steps[1].Outcome != "skipped" {
		t.Fatalf("wrong trace: %+v", result)
	}
	if got := trace(
		first.InspectionID,
		"GET",
	); got.Outcome != "destinationAuthorization" ||
		got.Steps[1].Outcome != "matched" {
		t.Fatalf("wrong second trace: %+v", got)
	}
	call("POST", "sb", flow(first.InspectionID, "invalid method"), 400)
	call("POST", "other", flow(first.InspectionID, "POST"), 410)
	call("POST", "sb", flow("unknown", "POST"), 410)
	if reads.Load() != 1 {
		t.Fatalf("opening and repeated local simulations made %d reads", reads.Load())
	}
	second := open()
	if first.SnapshotVersion == second.SnapshotVersion || first.InspectionID == second.InspectionID {
		t.Fatal("refresh did not pin a new inspection")
	}
	if trace(first.InspectionID, "POST").Status != 403 || trace(second.InspectionID, "POST").Status != 404 ||
		reads.Load() != 2 {
		t.Fatal("two open inspections did not retain independent snapshots")
	}
}

func TestSimulationDoesNotExecuteCallout(t *testing.T) {
	input := snapshotResource(
		t,
		"SecurityProfile",
		"scan",
		"uid",
		`{"rules":[{"name":"scan","match":[{"domains":["api.example.com"]}],"actions":{"httpCallout":{"provider":{"name":"scanner"},"request":{}}}},{"name":"later","match":[{"domains":["api.example.com"]}],"actions":{"block":{"statusCode":429}}}]}`,
	)
	view, err := prepareInspection(
		diagnosis.Snapshot{Sandbox: diagnosis.Sandbox{State: "published"}, Policies: []diagnosis.Resource{input}},
	)
	if err != nil {
		t.Fatal(err)
	}
	req, err := (simulationRequest{Method: "GET", URL: "https://api.example.com/path", Destination: "192.0.2.7:8443"}).httpRequest(
		t.Context(),
	)
	if err != nil || req.Port != 8443 {
		t.Fatalf("request: %+v %v", req, err)
	}
	trace := view.simulate(req, "")
	if trace.Outcome != "runtime" || len(trace.Steps) != 2 || trace.Steps[1].Outcome != "conditional" ||
		trace.Status != 0 {
		t.Fatalf("runtime trace %+v", trace)
	}
	input.UID = "recreated"
	view, err = prepareInspection(
		diagnosis.Snapshot{Sandbox: diagnosis.Sandbox{State: "published"}, Policies: []diagnosis.Resource{input}},
	)
	if err != nil || view.report.Policies[0].Available || view.simulate(req, "").Outcome != "missingReference" {
		t.Fatal("different policy UID was accepted")
	}
}

func TestWorkloadScopeSharesOneInspection(t *testing.T) {
	var reads atomic.Int32
	shared := snapshotResource(t, "SecurityProfile", "shared", "global", `{"rules":[]}`)
	snap := diagnosis.Snapshot{
		Sandbox: diagnosis.Sandbox{
			Target:          "workload",
			Name:            "runner",
			Namespace:       "demo",
			State:           "published",
			Replica:         "agentiod",
			SnapshotVersion: "v1",
		},
		Policies: []diagnosis.Resource{shared},
	}
	for i, id := range []string{"sb-a", "sb-b"} {
		snap.Sandboxes = append(snap.Sandboxes, diagnosis.Binding{Namespace: "demo", Name: id, UID: id})
		rule := fmt.Sprintf(
			`{"rules":[{"name":"block","match":[{"domains":["api.example.com"]}],"actions":{"block":{"statusCode":%d}}}]}`,
			403+i,
		)
		item := snapshotResource(t, "Sandbox", id, "source-"+id, rule)
		item.SandboxUID = id
		snap.Policies = append(snap.Policies, item)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.URL.Query().Get("target") != "workload" {
			t.Error("missing workload target")
		}
		if err := json.NewEncoder(w).Encode(snap); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	server, err := NewServer(
		t.Context(),
		&rest.Config{Host: upstream.URL},
		"test",
		"demo",
		"agentio-system",
		func(context.Context) (string, error) { return upstream.URL, nil },
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	handler := server.Handler()
	path := "http://localhost/api/diagnosis?namespace=demo&name=runner&target=workload"
	open := httptest.NewRecorder()
	handler.ServeHTTP(open, httptest.NewRequest("GET", path, nil))
	var report struct{ Data sandboxReport }
	if err := json.Unmarshal(
		open.Body.Bytes(),
		&report,
	); err != nil || open.Code != 200 ||
		len(report.Data.Sandboxes) != 2 {
		t.Fatalf("open: %s", open.Body.String())
	}
	for _, tc := range []struct {
		uid     string
		outcome string
		status  int
	}{{"", "destinationAuthorization", 0}, {"sb-a", "blocked", 403}, {"sb-b", "blocked", 404}, {"other", "", 0}} {
		body := fmt.Sprintf(
			`{"inspectionID":%q,"sandboxUID":%q,"url":"https://api.example.com/path","method":"GET"}`,
			report.Data.InspectionID,
			tc.uid,
		)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("POST", path, strings.NewReader(body)))
		if tc.uid == "other" {
			if response.Code != 400 {
				t.Fatalf("foreign sandbox: %d", response.Code)
			}
			continue
		}
		var result struct{ Data struct{ Trace httpTrace } }
		if err := json.Unmarshal(
			response.Body.Bytes(),
			&result,
		); err != nil || response.Code != 200 || result.Data.Trace.Outcome != tc.outcome ||
			result.Data.Trace.Status != tc.status {
			t.Fatalf("scope %q: %s", tc.uid, response.Body.String())
		}
		for _, step := range result.Data.Trace.Steps {
			if uid := report.Data.Policies[step.Policy].SandboxUID; uid != "" && uid != tc.uid {
				t.Fatalf("scope %s leaked into %s", uid, tc.uid)
			}
		}
	}
	if reads.Load() != 1 {
		t.Fatalf("got %d upstream reads", reads.Load())
	}
}
