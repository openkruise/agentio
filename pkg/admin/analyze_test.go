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
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
)

func TestSystemAnalysis(t *testing.T) {
	const group = "/apis/agents.kruise.io/v1alpha1/"
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected write %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		var body string
		switch r.URL.Path {
		case "/debug/configz":
			if r.URL.Query().Get("kind") != "AgentioConfig" {
				t.Errorf("unexpected filter %s", r.URL)
			}
			body = `{"synced":false,"items":[{"metadata":{"name":"effective"},"spec":{
				"defaultProviders":{"credentialProvider":"[REDACTED]"},
				"egressPolicies":[{},{"policy":"GATEWAY","gateway":{"service":"invalid"}}],
				"egressGateways":[{"name":"egress","namespace":"system"},{"name":"egress","namespace":"system"}],
				"sandboxExtProc":{"serviceRef":{"name":"epe"}}
			}}],"failures":[{"key":"bad-rule","message":"invalid rule"}]}`
		case "/api/v1/namespaces/system/pods":
			body = `{"kind":"PodList","apiVersion":"v1","items":[
				{"metadata":{"name":"control","labels":{"app":"agentiod"}},"spec":{"containers":[{"name":"discovery"}]},
				"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}},
				{"metadata":{"name":"filter","labels":{"app.kubernetes.io/name":"custom-epe"}},
				"spec":{"containers":[{"name":"epe","env":[{"name":"SAMPLE","value":"pod-private"}]}]},
				"status":{"phase":"Pending","initContainerStatuses":[{"name":"init","state":{"waiting":{"reason":"ErrImagePull"}}}]}},
				{"metadata":{"name":"route","labels":{"gateway.networking.k8s.io/gateway-name":"edge"}},
				"spec":{"containers":[{"name":"agentio-proxy"}]},"status":{"phase":"Pending",
				"conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable"}]}},
				{"metadata":{"name":"foreign","labels":{"gateway.networking.k8s.io/gateway-name":"other"}},
				"spec":{"containers":[{"name":"other"}]}},
				{"metadata":{"name":"old","labels":{"app":"agentiod"},"deletionTimestamp":"2026-12-01T12:00:00Z"},
				"spec":{"containers":[{"name":"discovery"}]}}]}`
		case group + "namespaces/demo/securityprofiles":
			if r.URL.Query().Get("limit") != "1500" {
				t.Errorf("not paginated: %s", r.URL)
			}
			if r.URL.Query().Get("continue") == "page2" {
				body = `{"kind":"SecurityProfileList","apiVersion":"agents.kruise.io/v1alpha1","items":[
					{"metadata":{"name":"denied","generation":3},"spec":{"name":"spec-private"},"status":{"conditions":[
					{"type":"ResolvedRefs","observedGeneration":3,"status":"False","reason":"SecretNotFound","message":"missing ref"}]}}]}`
			} else {
				body = `{"kind":"SecurityProfileList","apiVersion":"agents.kruise.io/v1alpha1",
					"metadata":{"continue":"page2"},"items":[{"metadata":{"name":"stale","generation":3},
					"status":{"conditions":[{"type":"Accepted","observedGeneration":2,"status":"False","message":"old failure"}]}}]}`
			}
		case group + "globaltrafficpolicies":
			w.WriteHeader(http.StatusForbidden)
			body = `{"kind":"Status","apiVersion":"v1","status":"Failure","code":403,"message":"cannot list global traffic policies","reason":"Forbidden"}`
		case group + "namespaces/demo/trafficpolicies", group + "globalsecurityprofiles":
			body = `{"kind":"List","apiVersion":"v1","items":[]}`
		default:
			t.Errorf("unexpected path %s", r.URL)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}))
	defer kube.Close()
	cfg := &rest.Config{Host: kube.URL}
	s, err := NewServer(
		t.Context(),
		cfg,
		"lab",
		"demo",
		"system",
		func(context.Context) (string, error) { return kube.URL, nil },
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureObservation(
		cfg,
		ObservationOptions{EPEName: "custom-epe", MetricsBackend: "off", LogsBackend: "off"},
	); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	request := func(ns string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/analyze?namespace="+ns, nil))
		return w
	}
	if got := request("bad.ns").Code; got != 400 {
		t.Fatalf("invalid namespace returned %d", got)
	}
	ready := httptest.NewRecorder()
	handler.ServeHTTP(ready, httptest.NewRequest("GET", "http://localhost/api/readiness", nil))
	if ready.Code != 200 || !strings.Contains(ready.Body.String(), `"epe":{"total":1,"ready":0}`) ||
		strings.Contains(ready.Body.String(), "pod-private") || strings.Contains(ready.Body.String(), "findings") {
		t.Fatalf("readiness without metrics: %s", ready.Body)
	}
	w := request("demo")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	for _, s := range []string{"old failure", "spec-private", "pod-private", "[REDACTED]"} {
		if strings.Contains(w.Body.String(), s) {
			t.Fatalf("unexpected %s in %s", s, w.Body)
		}
	}
	var response struct {
		Data analysisReport `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	report := response.Data
	checks := map[string]analysisCheck{}
	for _, c := range report.Checks {
		checks[c.Kind] = c
	}
	if report.At.IsZero() || report.SystemNamespace != "system" || len(checks) != 8 {
		t.Fatal(w.Body)
	}
	if checks["Runtime"].Skipped != "metricsOff" || checks["Service"].Skipped != "configPending" {
		t.Errorf("unexpected skipped checks: %s", w.Body)
	}
	pods := checks["Pod"]
	if pods.Count != 3 || pods.Errors != 1 || pods.Warnings != 1 || pods.Components["agentiod"].Ready != 1 ||
		pods.Findings[0].Code != "ContainerBlocked" || pods.Findings[1].Code != "SchedulingPending" {
		t.Errorf("pods: %+v", pods)
	}
	config := checks["AgentioConfig"]
	var codes []string
	for _, f := range config.Findings {
		codes = append(codes, f.Code)
	}
	if !slices.Equal(
		codes,
		[]string{
			"SyncPending",
			"CompileFailed",
			"InvalidEgress",
			"ShadowedEgress",
			"DuplicateGateway",
			"InvalidExtProc",
		},
	) {
		t.Errorf("config: %+v", config)
	}
	profiles := checks["SecurityProfile"]
	if profiles.Count != 2 || profiles.Warnings != 1 || profiles.Errors != 1 ||
		profiles.Findings[0].Code != "StatusPending" ||
		profiles.Findings[1].Code != "ResolvedRefsFalse" ||
		!strings.Contains(profiles.Findings[1].Evidence, "missing ref") {
		t.Errorf("profiles: %+v", profiles)
	}
	for kind, c := range checks {
		if (kind == "GlobalTrafficPolicy") != (c.Unavailable != "") {
			t.Errorf("unexpected coverage: %+v", c)
		}
	}
}

func TestAnalyzePolicyConditions(t *testing.T) {
	var check analysisCheck
	obj := &unstructured.Unstructured{}
	for i := range 51 {
		accepted, programmed := "True", "True"
		switch {
		case i < 25:
			accepted = "Unknown"
		case i < 50:
			accepted, programmed = "False", "False"
		}
		raw := fmt.Sprintf(`{"apiVersion":"agents.kruise.io/v1alpha1","kind":"TrafficPolicy",
			"metadata":{"name":"sample-%d","generation":3},"status":{"conditions":[
			{"type":"Programmed","status":%q,"observedGeneration":3},
			{"type":"Accepted","status":%q,"observedGeneration":3},
			{"type":"ResolvedRefs","status":"True","observedGeneration":3}]}}`, i, programmed, accepted)
		if err := obj.UnmarshalJSON([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		if err := check.checkConditions(obj); err != nil {
			t.Fatal(err)
		}
	}
	if check.Errors != 25 || check.Warnings != 25 || len(check.Findings) != 40 ||
		check.Findings[20].Code != "AcceptedFalse" || check.Findings[20].Name != "sample-25" {
		t.Errorf("unexpected samples: %+v", check)
	}
}
