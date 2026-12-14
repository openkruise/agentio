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
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"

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
	req, err := (simulationRequest{Method: "GET", URL: "https://api.example.com/path", Destination: "192.0.2.7:8443"}).matchInput(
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

func TestTCPCheckpointIsDistinctFromHTTPRule(t *testing.T) {
	profile := &security.SecurityProfile{
		Name: "worker",
		Uid:  "worker-id",
		PolicyJson: []byte(
			`{"rules":[{"name":"tcpRules","match":[{"domains":["other.test"]}],"actions":{"block":{}}}]}`,
		),
		TcpPolicy: &security.TCPPolicy{Rules: []*security.TCPRule{{
			Name:   "check",
			Match:  []*security.TCPMatch{{}},
			Action: security.TCPAction_TCP_ACTION_DENY,
		}}},
	}
	raw, err := proto.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	view, err := prepareInspection(diagnosis.Snapshot{
		Sandbox: diagnosis.Sandbox{State: "published"},
		Policies: []diagnosis.Resource{{
			Reference: diagnosis.Reference{
				Kind:      "SecurityProfile",
				Name:      profile.Name,
				UID:       profile.Uid,
				Available: true,
			},
			Value: raw,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := (simulationRequest{Method: "GET", URL: "https://api.example.test/"}).matchInput(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	steps := view.simulate(req, "").Steps
	if len(steps) != 2 || steps[0].TCP || !steps[1].TCP || steps[1].Outcome != "runtime" {
		t.Fatalf("incorrect HTTP/TCP trace: %+v", steps)
	}
}

func TestSimulationMatchInput(t *testing.T) {
	for _, tc := range []struct {
		url         string
		destination string
		host        string
		port        int32
		path        string
	}{
		{"http://api.test", "", "api.test", 80, "/"},
		{"https://api.test/a%2Fb?x=1", "", "api.test", 443, "/a%2Fb"},
		{"https://[2001:db8::1]:8443/data", "", "2001:db8::1", 8443, "/data"},
		{"http://api.test:8080/", "[2001:db8::1]:9000", "api.test", 9000, "/"},
		{"https://api.test:0", "", "api.test", 443, "/"},
		{"http://api.test:65536", "", "api.test", 80, "/"},
	} {
		flow := simulationRequest{Method: "GET", URL: tc.url, Destination: tc.destination}
		input, err := flow.matchInput(t.Context())
		if err != nil || input.Host != tc.host || input.Port != tc.port || input.Path != tc.path {
			t.Errorf("%s with destination %q: %+v, %v", tc.url, tc.destination, input, err)
		}
	}

	flow := simulationRequest{
		Method:  "POST",
		URL:     "https://api.test/?view=a%2Bb&bad=%XX&view=other",
		Headers: map[string]string{"X-Client": "console"},
	}
	input, err := flow.matchInput(t.Context())
	if err != nil || input.Method != "POST" || input.Scheme != "https" ||
		!slices.Equal(input.Query["view"], []string{"a+b", "other"}) ||
		!slices.Equal(input.Headers["x-client"], []string{"console"}) {
		t.Fatalf("unexpected match input: %+v, %v", input, err)
	}
	flow.Headers["x-client"] = "duplicate"
	if _, err := flow.matchInput(t.Context()); err == nil {
		t.Fatal("accepted duplicate header names with different casing")
	}
}

func TestSimulationMatchClausesAndBypass(t *testing.T) {
	shared := snapshotResource(t, "GlobalSecurityProfile", "platform", "platform-uid", `{"rules":[{
		"name":"fast-read","actions":{"bypass":true},"match":[
			{"domains":["api.example.test"],"methods":["GET"],"paths":[{"type":"Exact","value":"/health"}]},
			{"domains":["api.example.test"],"methods":["GET"],"ports":[8443],
			 "headers":[{"name":"x-client","value":"console"}],"queryParams":[{"name":"view","value":"summary"}]}
		]}]}`)
	inline := snapshotResource(t, "Sandbox", "analysis", "inline-uid", `{"rules":[{
		"name":"guard","match":[{"domains":["api.example.test"]}],"actions":{"block":{}}}]}`)
	inline.SandboxUID = "analysis-uid"
	view, err := prepareInspection(diagnosis.Snapshot{
		Sandbox:  diagnosis.Sandbox{Target: "workload", State: "published"},
		Policies: []diagnosis.Resource{shared, inline},
	})
	if err != nil {
		t.Fatal(err)
	}

	type decision struct {
		clause  int
		shared  string
		inline  string
		outcome string
		status  int
	}
	const baseURL = "https://api.example.test:8443"
	headers := map[string]string{"X-Client": "console"}
	fallback := decision{-1, "notMatched", "blocked", "blocked", http.StatusForbidden}
	for _, tc := range []struct {
		name        string
		url         string
		destination string
		headers     map[string]string
		want        decision
	}{
		{"first of two matching clauses wins", baseURL + "/health?view=summary", "", headers,
			decision{0, "bypass", "skipped", "bypass", 0}},
		{"second clause uses original destination port", "https://api.example.test/reports?view=summary",
			"192.0.2.10:8443", headers, decision{1, "bypass", "skipped", "bypass", 0}},
		{"missing header", baseURL + "/reports?view=summary", "", nil, fallback},
		{"different query value", baseURL + "/reports?view=detail", "", headers, fallback},
		{"destination port overrides URL port", baseURL + "/reports?view=summary", "192.0.2.10:443", headers, fallback},
		{"unmatched host", "https://other.example.test:8443/health?view=summary", "", headers,
			decision{-1, "notMatched", "notMatched", "destinationAuthorization", 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flow := simulationRequest{Method: "GET", URL: tc.url, Destination: tc.destination, Headers: tc.headers}
			req, err := flow.matchInput(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			trace := view.simulate(req, inline.SandboxUID)
			if len(trace.Steps) != 2 {
				t.Fatalf("unexpected trace: %+v", trace)
			}
			first, second := trace.Steps[0], trace.Steps[1]
			if first.Policy != 0 || first.Rule != "fast-read" || second.Policy != 1 || second.Rule != "guard" {
				t.Fatalf("unexpected evaluation order: %+v", trace.Steps)
			}
			got := decision{ptr.Deref(first.Match, -1), first.Outcome, second.Outcome, trace.Outcome, trace.Status}
			if got != tc.want {
				t.Errorf("decision = %+v, want %+v", got, tc.want)
			}
		})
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

func TestSimulationActionOrder(t *testing.T) {
	const callout = `"httpCallout":{"provider":{"name":"scan"},"request":{}}`
	const header = `"headerManipulation":{"set":[{"name":"x-tag","value":"static"}]}`
	for _, tc := range []struct {
		name    string
		actions string
		want    []string
		outcome string
	}{
		{"bypass first", `"bypass":true,"block":{}`, []string{"bypass"}, "bypass"},
		{"block before mutation", `"block":{},` + header, []string{"block"}, "blocked"},
		{"static then callout", header + "," + callout, []string{"headermutation", "httpcallout"}, "runtime"},
		{"dynamic before callout", strings.Replace(header, "static", "{{.Request.Host}}", 1) + "," + callout,
			[]string{"headermutation"}, "runtime"},
		{"disabled token", header + `,"tokenTransformation":{"disabled":true}`, []string{"headermutation"}, "matched"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"rules":[{"name":"check","match":[{"domains":["*"]}],"actions":{` + tc.actions + `}}]}`
			view, err := prepareInspection(diagnosis.Snapshot{
				Sandbox:  diagnosis.Sandbox{State: "published"},
				Policies: []diagnosis.Resource{snapshotResource(t, "SecurityProfile", "test", "id", raw)},
			})
			if err != nil {
				t.Fatal(err)
			}
			req, err := (simulationRequest{Method: "GET", URL: "https://example.test"}).matchInput(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			trace := view.simulate(req, "")
			if len(trace.Steps) != 1 || trace.Steps[0].Outcome != tc.outcome ||
				!slices.Equal(trace.Steps[0].Actions, tc.want) {
				t.Fatalf("unexpected actions: %+v", trace)
			}
		})
	}
}

func TestSimulationRejectsInvalidPublishedProfile(t *testing.T) {
	for _, raw := range []string{
		`null`,
		`{"rules":[{"name":"bad","match":[{"domains":["*"],"paths":[{"type":"Regex","value":"["}]}]}]}`,
		`{"rules":[{"name":"bad","actions":{"httpCallout":{"request":{}}}}]}`,
	} {
		view, err := prepareInspection(diagnosis.Snapshot{
			Sandbox:  diagnosis.Sandbox{State: "published"},
			Policies: []diagnosis.Resource{snapshotResource(t, "SecurityProfile", "test", "id", raw)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := view.initialTrace("").Outcome; got != "invalidPublishedProfile" {
			t.Errorf("invalid profile %s: got %s", raw, got)
		}
	}
}
