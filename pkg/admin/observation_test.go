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
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

func TestObservationBackends(t *testing.T) {
	var scrapes atomic.Int32
	mux := http.NewServeMux()
	kube := httptest.NewServer(mux)
	defer kube.Close()
	port := kube.Listener.Addr().(*net.TCPAddr).Port
	mux.HandleFunc("GET /api/v1/namespaces/system/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fieldSelector") != "status.phase=Running" {
			t.Error("missing phase selector")
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprintf(w, `{"apiVersion":"v1","kind":"PodList","items":[
            {"metadata":{"name":"edge","uid":"g","labels":{"gateway.networking.k8s.io/gateway-name":"edge"}},
             "status":{"podIP":"127.0.0.1"},"spec":{"containers":[{"name":"agentio-proxy","ports":[{"name":"metrics","containerPort":%d}]}]}},
            {"metadata":{"name":"filters","uid":"e","labels":{"app.kubernetes.io/name":"custom-epe"}},
             "status":{"podIP":"127.0.0.1"},"spec":{"containers":[{"name":"epe","ports":[{"name":"metrics","containerPort":%d}]}]}},
            {"metadata":{"name":"ignored","labels":{"app":"unrelated"}},"spec":{"containers":[{"name":"epe"}]}}
        ]}`, port, port); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("GET /stats/prometheus", func(w http.ResponseWriter, r *http.Request) {
		scrapes.Add(1)
		filter := r.URL.Query().Get("filter")
		if !strings.Contains(filter, requestMetric) || !strings.Contains(filter, durationMetric) ||
			!strings.Contains(filter, "ext_proc") {
			t.Errorf("missing Envoy stats filter: %q", filter)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected forwarded credentials")
		}
		if _, err := fmt.Fprintln(w, `# TYPE istio_requests_total counter
istio_requests_total{response_code="200"} 7`); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if _, err := fmt.Fprintln(w, `# TYPE epe_profile_stale gauge
epe_profile_stale{scope="global"} 1
epe_profile_stale{scope="pod"} 2
# TYPE epe_plugin_calls_total counter
epe_plugin_calls_total{outcome="allow"} 45
epe_plugin_calls_total{outcome="error"} 2`); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("GET /api/v1/namespaces/system/pods/{pod}/log", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("tailLines") != "3" || q.Get("sinceSeconds") != "900" || q.Get("limitBytes") != "524288" ||
			q.Get("timestamps") != "true" {
			t.Errorf("unbounded Pod logs: %v", q)
		}
		if r.PathValue("pod") == "filters" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if q.Get("container") != "agentio-proxy" {
			t.Error("wrong container")
		}
		if _, err := fmt.Fprintln(w, `2026-12-12T10:00:00Z {"request_id":"old","response_code":200}
2026-12-12T10:00:01Z unrelated
2026-12-12T10:00:02Z {"request_id":"abc","response_code":"403","method":"GET","path":"/v1?q=secret","headers":"secret"}`); err != nil {
			t.Error(err)
		}
	})
	cfg := &rest.Config{Host: kube.URL, BearerToken: "test"}
	for _, tc := range []struct {
		metrics bool
		logs    bool
	}{{}, {true, false}, {false, true}, {true, true}} {
		var opts ObservationOptions
		opts.BindFlags(flag.NewFlagSet("admin", flag.ContinueOnError))
		opts.EPEName, opts.TailLines = "custom-epe", 2
		if tc.metrics {
			opts.MetricsBackend = "direct"
		}
		if tc.logs {
			opts.LogsBackend = "podLogs"
		}
		s := &Server{rootNamespace: "system"}
		if err := s.ConfigureObservation(cfg, opts); err != nil {
			t.Fatal(err)
		}
		handler := s.Handler()
		get := func(path string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost/api/"+path, nil))
			return w
		}
		for path, enabled := range map[string]bool{"metrics": tc.metrics, "logs": tc.logs} {
			if !enabled && get(path).Code != http.StatusNotFound {
				t.Errorf("disabled route %s", path)
			}
			if strings.Contains(get("session").Body.String(), `"`+path+`":true`) != enabled {
				t.Errorf("session flag %s", path)
			}
		}
		if tc.metrics {
			before := scrapes.Load()
			var g sync.WaitGroup
			for range 4 {
				g.Go(func() {
					w := get("metrics")
					body := w.Body.String()
					if w.Code != 200 || !strings.Contains(body, `"stale":3`) ||
						!strings.Contains(body, `"pluginErrors":2`) ||
						!strings.Contains(body, `"requests":7`) ||
						!strings.Contains(body, `"codes":null`) {
						t.Errorf("initial metrics: %s", body)
					}
				})
			}
			g.Wait()
			if scrapes.Load() != before+1 {
				t.Error("browsers did not share sample")
			}
		}
		if tc.logs {
			w := get("logs?namespace=ignored&pod=ignored")
			var result struct{ Data logsReport }
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			d := result.Data
			if w.Code != 200 || len(d.Replicas) != 2 || d.Replicas[0].Error == "" || d.Replicas[1].Skipped != 1 ||
				!d.Truncated || len(d.Records) != 1 || d.Records[0].Path != "/v1" || strings.Contains(w.Body.String(), "secret") {
				t.Fatalf("partial logs: %s", w.Body)
			}
		}
	}
}

func TestObservationWithoutPods(t *testing.T) {
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprint(w, `{"apiVersion":"v1","kind":"PodList","items":[]}`); err != nil {
			t.Error(err)
		}
	}))
	defer kube.Close()
	s := &Server{rootNamespace: "system"}
	opts := ObservationOptions{
		MetricsBackend: "direct",
		LogsBackend:    "podLogs",
		Interval:       time.Second,
		Retention:      time.Minute,
		TailLines:      500,
	}
	if err := s.ConfigureObservation(&rest.Config{Host: kube.URL}, opts); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"metrics": `"codes":null`, "logs": `"records":[]`} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/"+path, nil))
		if !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Body.String(), `"replicas":[]`) {
			t.Errorf("empty %s: %s", path, w.Body)
		}
	}
}

func TestTrafficIntervals(t *testing.T) {
	read := func(uid string, success, failed, fast int) replicaMetrics {
		r := replicaMetrics{podTarget: podTarget{Component: gateway, uid: uid}}
		txt := fmt.Sprintf(`# TYPE istio_requests_total counter
istio_requests_total{response_code="200"} %d
istio_requests_total{response_code="500"} %d
# TYPE istio_request_duration_milliseconds histogram
istio_request_duration_milliseconds_bucket{le="10"} %d
istio_request_duration_milliseconds_bucket{le="100"} %d
istio_request_duration_milliseconds_bucket{le="+Inf"} %d
istio_request_duration_milliseconds_count %d
istio_request_duration_milliseconds_sum 100
`, success, failed, fast, success+failed, success+failed, success+failed)
		if err := r.readMetrics(strings.NewReader(txt)); err != nil {
			t.Fatal(err)
		}
		return r
	}
	old := []replicaMetrics{read("a", 20, 0, 10), read("b", 100, 5, 30)}
	now := []replicaMetrics{read("a", 100, 0, 90), read("b", 115, 10, 40)}
	sample := func() trafficPoint { return traffic(time.Now(), 10*time.Second, old, now) }
	p := sample()
	if p.Contributing != 2 || p.Codes["200"] != 95 || p.Codes["500"] != 5 || p.P99 == nil || math.Abs(*p.P99-91) > .01 {
		t.Fatalf("merged buckets and codes: %+v", p)
	}
	now[0].restarts++
	if p = sample(); p.Contributing != 1 || p.Codes["200"] != 15 {
		t.Fatalf("restart: %+v", p)
	}
	now[1] = read("b", 1, 0, 1)
	if p = sample(); p.Codes != nil || p.P99 != nil {
		t.Fatalf("reset: %+v", p)
	}
	now = old
	if p = sample(); p.Contributing != 2 || p.Codes["200"] != 0 || p.P99 != nil {
		t.Fatalf("idle: %+v", p)
	}
	r := replicaMetrics{podTarget: podTarget{Component: gateway}}
	if err := r.readMetrics(strings.NewReader("agentio_gateway_agent_scrape_failures_total 1\n")); err == nil {
		t.Fatal("agent-only response cannot establish traffic")
	}
}

func TestJoinLogEvents(t *testing.T) {
	gatewayRow, ok := parseRequest(podTarget{Component: gateway, Name: "edge"}, []byte(
		`2026-12-12T10:00:02.0123Z {"request_id":"x","response_code":403,"workload_namespace":"ns","workload_name":"job","duration":"52"}`,
	))
	if !ok {
		t.Fatal("gateway parse")
	}
	epeRow, ok := parseRequest(podTarget{Component: epe, Name: "filters"}, []byte(
		`2026-12-12T10:00:02Z {"msg":"egress request handled","requestID":"x","pod":"ns/job","outcome":"blocked","actions":["block:block:ns/p/r#1"],"error":"sensitive"}`,
	))
	if !ok {
		t.Fatal("EPE parse")
	}
	rows := joinRequests([]requestLog{epeRow, gatewayRow})
	if len(rows) != 1 || rows[0].Outcome != "blocked" || rows[0].Code != "403" || len(rows[0].Actions) != 1 {
		t.Fatal(rows)
	}
	if len(joinRequests([]requestLog{gatewayRow, epeRow, epeRow})) != 3 {
		t.Error("reused ID joined")
	}
	epeRow.Workload = "another/job"
	if len(joinRequests([]requestLog{gatewayRow, epeRow})) != 2 {
		t.Error("different workloads joined")
	}
	gatewayRow.ID, epeRow.ID = "", ""
	gatewayRow.Workload = epeRow.Workload
	if len(joinRequests([]requestLog{gatewayRow, epeRow})) != 2 {
		t.Error("absent ID joined")
	}
}

func TestObservationConfig(t *testing.T) {
	for _, o := range []ObservationOptions{
		{MetricsBackend: "bad", LogsBackend: "off"},
		{MetricsBackend: "off", LogsBackend: "bad"},
		{MetricsBackend: "direct", LogsBackend: "off", Interval: time.Second, Retention: time.Millisecond},
		{MetricsBackend: "off", LogsBackend: "podLogs", TailLines: 2001},
		{MetricsBackend: "off", LogsBackend: "podLogs", TailLines: 10, MaxLogPods: 33},
		{MetricsBackend: "off", LogsBackend: "podLogs", TailLines: 10, LogBudget: 1},
		{MetricsBackend: "off", LogsBackend: "sls", TailLines: 10, SLSEndpoint: "http://project.test", SLSCredentialsFile: "file", SLSLogstore: "store", SLSRegion: "cn-hangzhou"},
		{MetricsBackend: "prometheus", LogsBackend: "off", Interval: time.Minute, Retention: time.Minute, PrometheusURL: "http://prom.test", PrometheusTokenFile: "file"},
	} {
		s := &Server{rootNamespace: "system"}
		if s.ConfigureObservation(&rest.Config{Host: "http://localhost"}, o) == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}
