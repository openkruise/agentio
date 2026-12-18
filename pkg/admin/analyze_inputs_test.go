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
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

func TestAnalysisSharedInputs(t *testing.T) {
	var configs, pods, globals, slicesRead atomic.Int32
	const group = "/apis/agents.kruise.io/v1alpha1/"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		var body string
		switch r.URL.Path {
		case "/debug/configz":
			configs.Add(1)
			body = `{"synced":true,"items":[{"metadata":{"name":"effective"},"spec":{
   "egressPolicies":[{"matchPorts":["443"],"policy":"GATEWAY","gateway":{"service":"edge.system.svc"}},
   {"policy":"GATEWAY","gateway":{"service":"edge.system.svc"}}],
   "sandboxExtProc":{"serviceRef":{"namespace":"system","name":"filters"}},
   "additionalExtProcs":[{"name":"external","service":"outside.test"}]}}]}`
		case "/api/v1/namespaces/system/services/edge":
			body = `{"kind":"Service","apiVersion":"v1","metadata":{"name":"edge"},"spec":{"type":"ClusterIP"}}`
		case "/api/v1/namespaces/system/services/filters":
			w.WriteHeader(404)
			body = `{"kind":"Status","apiVersion":"v1","status":"Failure","code":404,"reason":"NotFound"}`
		case "/apis/discovery.k8s.io/v1/namespaces/system/endpointslices":
			slicesRead.Add(1)
			if r.URL.Query().Get("labelSelector") != "kubernetes.io/service-name=edge" {
				t.Error(r.URL)
			}
			body = `{"kind":"EndpointSliceList","apiVersion":"discovery.k8s.io/v1","items":[{"endpoints":[
    {"addresses":["10.0.0.1"],"conditions":{"ready":false}},
    {"addresses":["10.0.0.2"],"conditions":{"ready":true,"terminating":true}}]}]}`
		case "/api/v1/namespaces/system/pods":
			body = `{"apiVersion":"v1","kind":"PodList","items":[]}`
		case "/api/v1/namespaces/demo/pods", "/api/v1/pods":
			team := "a"
			if r.URL.Path == "/api/v1/pods" {
				globals.Add(1)
				team = "b"
			} else {
				pods.Add(1)
			}
			body = fmt.Sprintf(`{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1","items":[
    {"metadata":{"name":"pod","labels":{"team":%q}}}]}`, team)
		case group + "namespaces/demo/trafficpolicies", group + "namespaces/demo/securityprofiles",
			group + "globaltrafficpolicies", group + "globalsecurityprofiles":
			body = `{"kind":"List","apiVersion":"v1","items":[{"metadata":{"name":"demo","generation":2},
    "spec":{"selector":{"matchExpressions":[{"key":"team","operator":"In","values":["b"]}]}}}]}`
		default:
			t.Errorf("unexpected input %s", r.URL)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	s, err := NewServer(t.Context(), &rest.Config{Host: upstream.URL}, "lab", "demo", "system",
		func(context.Context) (string, error) { return upstream.URL, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	checks := runAnalyzers(s.analyzers(t.Context(), "demo"))
	for _, c := range checks {
		if c.Unavailable != "" {
			t.Errorf("%s: %s", c.Kind, c.Unavailable)
		}
		switch c.Kind {
		case "Service":
			if c.Count != 2 || c.Errors != 2 || c.Findings[0].Code != "NoReadyEndpoint" ||
				c.Findings[1].Code != "ServiceMissing" {
				t.Error(c)
			}
		case "TrafficPolicy", "SecurityProfile":
			if c.Warnings != 2 || c.Findings[1].Code != "SelectorNoPods" {
				t.Error(c)
			}
		case "GlobalTrafficPolicy", "GlobalSecurityProfile":
			if c.Warnings != 1 || c.Findings[0].Code != "StatusPending" {
				t.Error(c)
			}
		}
	}
	if configs.Load() != 1 || pods.Load() != 1 || globals.Load() != 1 || slicesRead.Load() != 1 {
		t.Errorf(
			"config=%d labels=%d global=%d endpoints=%d",
			configs.Load(),
			pods.Load(),
			globals.Load(),
			slicesRead.Load(),
		)
	}
}

func TestAnalyzerRegistration(t *testing.T) {
	var reads atomic.Int32
	unavailable := sharedInput(func() (int, error) {
		reads.Add(1)
		return 0, context.DeadlineExceeded
	})
	inspect := func(c *analysisCheck, n int) error {
		c.Count = n
		return nil
	}
	ready := sharedInput(func() (int, error) { return 42, nil })
	plan := []analyzer{
		unavailable.bind("First", inspect),
		ready.bind("Available", inspect),
		unavailable.bind("Third", inspect),
	}
	if reads.Load() != 0 {
		t.Fatal("input fetched during registration")
	}
	got := runAnalyzers(plan)
	if reads.Load() != 1 || got[0].Kind != "First" || got[0].Unavailable == "" ||
		got[1].Count != 42 || got[1].Unavailable != "" || got[2].Unavailable != got[0].Unavailable {
		t.Errorf("expected stable order and isolated input failure, reads=%d, got=%+v", reads.Load(), got)
	}
}

func TestRuleOrder(t *testing.T) {
	for _, tc := range []struct {
		path  string
		rules string
		want  string
	}{
		{"rules", `[{"match":[{"domains":["api"]}],"actions":{"block":{}}},
  {"match":[{"domains":["api"]}],"actions":{"bypass":true}}]`, "RuleConflict"},
		{"rules", `[{"match":[{"domains":["api"]}],"actions":{"block":{}}},
  {"match":[{"domains":["api"]}],"actions":{"block":{}}}]`, "RuleShadowed"},
		{"rules", `[{"match":[{"domains":["api"]}],"actions":{"audit":[]}},
  {"match":[{"domains":["api"]}],"actions":{"block":{}}}]`, ""},
		{"rules", `[{"match":[{"domains":["api"]}],"actions":{"bypass":true}},
  {"match":[{"domains":["web"]}],"actions":{"block":{}}}]`, ""},
		{"egress.rules", `[{"action":"allow"},{"to":[{"cidr":"10.0.0.0/8"}],"action":"reject"}]`, "RuleConflict"},
		{"ingress.rules", `[{"action":"allow","ports":[{"port":80}]},{"action":"reject","ports":[{"port":443}]}]`, ""},
	} {
		var rules []any
		if err := json.Unmarshal([]byte(tc.rules), &rules); err != nil {
			t.Fatal(err)
		}
		var result analysisCheck
		if err := inspectOrder(&result, "policy", tc.path, rules); err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && len(result.Findings) > 0 ||
			tc.want != "" && (len(result.Findings) != 1 || result.Findings[0].Code != tc.want) {
			t.Errorf("%s: %+v", tc.rules, result)
		}
	}
}

func TestRuntimeSignals(t *testing.T) {
	read := func(component, name, text string) replicaMetrics {
		r := replicaMetrics{podTarget: podTarget{Component: component, Name: name, uid: name}}
		if err := r.readMetrics(strings.NewReader(text)); err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := []replicaMetrics{
		read(agentiod, "cp", "agentio_xds_nacks_total 7\nagentio_xds_push_failures_total 4\n"),
		read(gateway, "edge", "envoy_http_ext_proc_message_timeouts 1\nenvoy_http_ext_proc_streams_failed 2\n"),
		read(epe, "filter", "epe_plugin_calls_total{outcome=\"error\"} 2\n"),
	}
	var cold analysisCheck
	if err := cold.runtimeSignals(metricsReport{Replicas: before}); err != nil || len(cold.Findings) != 0 ||
		!slices.Contains(cold.Notes, "counterBaseline") {
		t.Fatal(err, cold)
	}
	now := []replicaMetrics{
		read(
			agentiod,
			"cp",
			"agentio_xds_connections 1\nagentio_xds_nacks_total 9\nagentio_xds_push_failures_total 1\n",
		),
		read(
			gateway,
			"edge",
			"agentio_gateway_agent_ads_connected 0\nenvoy_http_ext_proc_message_timeouts 2\nenvoy_http_ext_proc_streams_failed 2\n",
		),
		read(epe, "filter", `agentio_xds_client_connected 1
epe_profile_stale{scope="global"} 3
epe_profile_unenforced 1
epe_profile_inputs_unavailable 2
epe_plugin_calls_total{outcome="error"} 99
`),
	}
	now[2].restarts++
	traffic(time.Now(), 15, before, now)
	var result analysisCheck
	if err := result.runtimeSignals(metricsReport{Replicas: now}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range result.Findings {
		got = append(got, f.Code)
	}
	if !slices.Equal(
		got,
		[]string{"XDSRejected", "XDSDisconnected", "ExtProcTimeout", "EPEStale", "EPEUnenforced", "EPEInputsMissing"},
	) {
		t.Errorf("unexpected signals %v", got)
	}
}
