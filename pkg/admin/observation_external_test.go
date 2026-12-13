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
	"compress/zlib"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

func TestExternalObservation(t *testing.T) {
	var metrics, logs atomic.Int32
	mux := http.NewServeMux()
	provider := httptest.NewTLSServer(mux)
	defer provider.Close()
	old := scrapeClient.Transport
	scrapeClient.Transport = provider.Client().Transport
	defer func() { scrapeClient.Transport = old }()
	mux.HandleFunc("GET /prom/api/v1/query", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if !strings.Contains(q, `namespace="system",pod!="",cluster="dev"`) ||
			!strings.Contains(
				q,
				durationMetric+"_bucket",
			) || !strings.Contains(q, "max(timestamp(istio_requests_total") ||
			r.Header.Get("Authorization") != "Bearer reader" {
			t.Errorf("unexpected Prometheus request %s", q)
		}
		n := min(metrics.Add(1), 2) * 10
		if _, err := fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[
      {"metric":{},"value":[100,"%[1]d"]},
      {"metric":{"__name__":"istio_requests_total","pod":"edge","response_code":"503"},"value":[100,"%[1]d"]},
      {"metric":{"__name__":"istio_request_duration_milliseconds_bucket","pod":"edge","le":"100"},"value":[100,"%[1]d"]},
      {"metric":{"__name__":"istio_request_duration_milliseconds_bucket","pod":"edge","le":"+Inf"},"value":[100,"%[1]d"]},
      {"metric":{"__name__":"epe_plugin_calls_total","pod":"filters","outcome":"error"},"value":[100,"3"]},
      {"metric":{"__name__":"epe_plugin_calls_total","pod":"filters","outcome":"ok"},"value":[100,"7"]}
    ]}}`, n); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("POST /logstores/access/logs", func(w http.ResponseWriter, r *http.Request) {
		logs.Add(1)
		var body struct {
			From, To, Line int64
			Reverse        bool
			Query          string
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if !body.Reverse || body.Line != 100 || body.To-body.From != 900 || body.Query != "agentio" ||
			!strings.Contains(r.Header.Get("Authorization"), "/cn-hangzhou/sls/aliyun_v4_request,Signature=") ||
			r.Header.Get(
				"x-acs-security-token",
			) != "sts" || r.Header.Get("x-log-date") == "" || len(r.Header.Get("x-log-content-sha256")) != 64 {
			t.Error("invalid SLS query or signature headers")
		}
		w.Header().Set("x-log-compresstype", "gzip")
		compressed := zlib.NewWriter(w)
		defer func() {
			if err := compressed.Close(); err != nil {
				t.Error(err)
			}
		}()
		if _, err := fmt.Fprint(compressed, `{"meta":{"progress":"Incomplete"},"data":[
      {"__time__":"1700000000","_pod_name_":"edge","content":"{\"response_code\":503,\"request_id\":\"a\",\"path\":\"/v1?private\"}"},
      {"__time__":"1700000001","__tag__:_pod_name_":"filters","msg":"egress request handled","requestID":"a","outcome":"blocked","actions":"[\"deny\"]","extra":"private"},
      {"__time__":"1700000002","response_code":"201","duration":"23","path":"/ok"},
      {"__time__":"1700000003","content":"other"}]}`); err != nil {
			t.Error(err)
		}
	})
	var o ObservationOptions
	o.BindFlags(flag.NewFlagSet("admin", flag.ContinueOnError))
	o.MetricsBackend, o.PrometheusURL, o.PrometheusSelector = "prometheus", provider.URL+"/prom", `cluster="dev"`
	o.LogsBackend, o.SLSEndpoint, o.SLSRegion, o.SLSLogstore, o.SLSQuery = "sls", provider.URL, "cn-hangzhou", "access", "agentio"
	o.PrometheusTokenFile, o.SLSCredentialsFile = t.TempDir()+"/token", t.TempDir()+"/credentials.json"
	if err := os.WriteFile(o.PrometheusTokenFile, []byte("reader\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.SLSCredentialsFile, []byte(`{"accessKeyId":"mock","accessKeySecret":"private","securityToken":"sts"}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Server{rootNamespace: "system"}
	if err := s.ConfigureObservation(nil, o); err != nil {
		t.Fatal(err)
	}
	first, err := s.metrics.sample(t.Context())
	if err != nil || first.Backend != "prometheus" || first.Bytes == 0 || len(first.Replicas) != 2 ||
		first.Replicas[0].Values["pluginErrors"] != 3 {
		t.Fatalf("metrics: %+v %v", first, err)
	}
	if _, err := s.metrics.sample(t.Context()); err != nil || metrics.Load() != 1 {
		t.Fatal("uncached metrics", err)
	}
	s.metrics.(*metricsSampler).last.At = time.Now().Add(-31 * time.Second)
	next, err := s.metrics.sample(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	point := next.History[1]
	if point.Seconds != 10 || point.Codes["503"] != 10 || point.P99 == nil || *point.P99 != 99 {
		t.Fatalf("traffic: %+v", point)
	}
	s.metrics.(*metricsSampler).last.At = time.Now().Add(-31 * time.Second)
	repeated, err := s.metrics.sample(t.Context())
	if err != nil || len(repeated.History) != 2 {
		t.Fatalf("duplicate scrape: %+v %v", repeated.History, err)
	}
	for range 2 {
		d, err := s.logs.recent(t.Context(), "")
		if err != nil || d.Backend != "sls" || !d.Truncated || d.Bytes == 0 || len(d.Records) != 2 ||
			d.Replicas[0].Skipped != 1 ||
			d.Records[1].EPE != "filters" ||
			d.Records[1].Gateway != "edge" ||
			d.Records[1].Path != "/v1" {
			t.Fatalf("logs: %+v %v", d, err)
		}
		raw, err := json.Marshal(d)
		if err != nil || strings.Contains(string(raw), "private") {
			t.Fatal("unexpected log payload", err)
		}
	}
	if _, err := s.logs.recent(t.Context(), "edge"); err == nil || logs.Load() != 1 {
		t.Fatal("unexpected SLS query")
	}
}

func TestBoundedPodLogs(t *testing.T) {
	var lists, reads, active, peak atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/namespaces/system/pods", func(w http.ResponseWriter, r *http.Request) {
		lists.Add(1)
		var pods []string
		for i := range 20 {
			pods = append(
				pods,
				fmt.Sprintf(
					`{"metadata":{"name":"gw-%d","labels":{"gateway.networking.k8s.io/gateway-name":"edge"}},"spec":{"containers":[{"name":"agentio-proxy"}]}}`,
					i,
				),
			)
		}
		pods = append(
			pods,
			`{"metadata":{"name":"filter","labels":{"app.kubernetes.io/name":"agentio-epe"}},"spec":{"containers":[{"name":"epe"}]}}`,
		)
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprintf(w, `{"apiVersion":"v1","kind":"PodList","items":[%s]}`, strings.Join(pods, ",")); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("GET /api/v1/namespaces/system/pods/{pod}/log", func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		for p := peak.Load(); p < n && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		limit := r.URL.Query().Get("limitBytes")
		if limit != "8192" && limit != "65536" {
			t.Errorf("bad limit %s", limit)
		}
		if _, err := fmt.Fprint(w, strings.Repeat("x", 9000)); err != nil {
			t.Error(err)
		}
	})
	kube := httptest.NewServer(mux)
	defer kube.Close()
	var o ObservationOptions
	o.BindFlags(flag.NewFlagSet("admin", flag.ContinueOnError))
	o.LogsBackend, o.LogBudget = "podLogs", 65536
	s := &Server{rootNamespace: "system"}
	if err := s.ConfigureObservation(&rest.Config{Host: kube.URL, QPS: 100, Burst: 100}, o); err != nil {
		t.Fatal(err)
	}
	var g sync.WaitGroup
	for range 4 {
		g.Go(func() {
			d, err := s.logs.recent(t.Context(), "")
			if err != nil || !d.Sampled || len(d.Candidates) != 21 || len(d.Replicas) != 8 ||
				d.Replicas[1].Component != epe ||
				!d.Truncated ||
				d.Bytes != 65536 {
				t.Errorf("unexpected sample: %+v %v", d, err)
			}
		})
	}
	g.Wait()
	if lists.Load() != 1 || reads.Load() != 8 || peak.Load() > 4 {
		t.Fatalf("lists=%d reads=%d concurrency=%d", lists.Load(), reads.Load(), peak.Load())
	}
	d, err := s.logs.recent(t.Context(), "gw-19")
	if err != nil || d.Sampled || len(d.Replicas) != 1 || d.Replicas[0].Name != "gw-19" || d.Bytes != 9000 {
		t.Fatalf("selected Pod: %+v %v", d, err)
	}
	if _, err := s.logs.recent(t.Context(), "unrelated"); err == nil || reads.Load() != 9 {
		t.Fatal("invalid Pod selection")
	}
}

func TestObservationProviderErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{{http.StatusBadGateway, "private"}, {http.StatusOK, "private"}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			if _, err := fmt.Fprint(w, tc.body); err != nil {
				t.Error(err)
			}
		}))
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = externalRead(req, make(chan struct{}, 1), 4)
		server.Close()
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("unexpected provider error: %v", err)
		}
	}
	for _, response := range []string{`{"status":"success","warnings":["partial"],"data":{"resultType":"vector","result":[]}}`,
		`{"status":"success","data":{"resultType":"matrix"}}`, `{"status":"error"}`} {
		if err := parsePrometheus([]byte(response), &metricsReport{}); err == nil {
			t.Error("accepted incomplete metrics")
		}
	}
}
