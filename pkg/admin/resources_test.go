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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/rest"

	"github.com/openkruise/agentio/pkg/diagnosis"
)

func TestResourcePages(t *testing.T) {
	const total = 1003
	var lists, summaries atomic.Int32
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/demo/pods" {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
		}
		q := r.URL.Query()
		first, end := 0, total
		var next string
		if q.Get("fieldSelector") == "metadata.name=pod-0001" {
			first, end = 1, 2
		} else {
			lists.Add(1)
			if q.Get("limit") != "500" {
				t.Errorf("unbounded list: %v", q)
			}
			if token := q.Get("continue"); token != "" {
				var err error
				first, err = strconv.Atoi(token)
				if err != nil {
					t.Error(err)
				}
			}
			end = min(first+500, total)
			if end < total {
				next = strconv.Itoa(end)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprintf(
			w,
			`{"apiVersion":"v1","kind":"PodList","metadata":{"continue":%q},"items":[`,
			next,
		); err != nil {
			t.Error(err)
		}
		for i := first; i < end; i++ {
			if i > first {
				if _, err := fmt.Fprint(w, ","); err != nil {
					t.Error(err)
				}
			}
			ready := "True"
			if i == 0 {
				ready = "False"
			}
			if _, err := fmt.Fprintf(
				w,
				`{"metadata":{"name":"pod-%04d","namespace":"demo","labels":{"role":"job"},"annotations":{"private":"omit-this"}},"spec":{"nodeName":"n1","serviceAccountName":"sa","containers":[{"name":"omit-this"}]},"status":{"podIP":"10.1.%d.%d","phase":"Running","conditions":[{"type":"Ready","status":%q}]}}`,
				i,
				i/256,
				i%256,
				ready,
			); err != nil {
				t.Error(err)
			}
		}
		if _, err := fmt.Fprint(w, "]}"); err != nil {
			t.Error(err)
		}
	}))
	defer kube.Close()
	debug := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("target") != "workload" || q.Get("namespace") != "demo" || r.URL.Path != diagnosis.SnapshotPath ||
			r.Method != "GET" {
			t.Errorf("unexpected publication query %s", r.URL)
		}
		if q.Get("view") == "summary" {
			summaries.Add(1)
			batch := make(map[string]diagnosis.Publication)
			for _, name := range q["name"] {
				item := diagnosis.Publication{State: "published"}
				if name == "pod-0000" {
					item.State = "unpublished"
				}
				if name == "pod-0001" {
					item.Sandboxes = 2
				}
				batch[name] = item
			}
			if err := json.NewEncoder(w).Encode(batch); err != nil {
				t.Error(err)
			}
			return
		}
		if _, err := fmt.Fprint(
			w,
			`{"namespace":"demo","target":"workload","name":"pod-0001","state":"published","replica":"cp","sandboxes":[{"name":"review","namespace":"demo"}],"policies":[{"kind":"SecurityProfile","name":"guard","available":true,"value":"YWJj"},{"kind":"Sandbox","name":"review","value":"YWJj"}]}`,
		); err != nil {
			t.Error(err)
		}
	}))
	defer debug.Close()
	s, err := NewServer(t.Context(), &rest.Config{Host: kube.URL, QPS: -1}, "test", "demo", "system",
		func(context.Context) (string, error) { return debug.URL, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	get := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/resources/workloads"+path, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "omit-this") ||
			strings.Contains(w.Body.String(), "YWJj") {
			t.Fatalf("unexpected response: %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	start := time.Now()
	body := get("?namespace=demo")
	t.Logf("%d Pods: first page %v, %d bytes", total, time.Since(start), len(body))
	var page struct {
		Data struct {
			Total  int
			Rows   []resourceRow
			Counts map[string]int
		}
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	p := page.Data
	if p.Total != total || len(p.Rows) != resourcePageSize || p.Rows[0].Ready || !p.Rows[1].Ready ||
		p.Rows[1].Sandboxes != 2 || p.Counts["linked"] != 1 || p.Counts["published"] != total-1 || strings.Contains(body, "labels") {
		t.Fatalf("wrong summary: %s", body)
	}
	start = time.Now()
	if page2 := get("?namespace=demo&page=2"); !strings.Contains(page2, "pod-0020") ||
		strings.Contains(page2, "pod-0019") {
		t.Fatalf("page 2: %s", page2)
	}
	t.Logf("cached page %v", time.Since(start))
	if filtered := get("?namespace=demo&q=pod-000&state=published&status=ready&sort=desc&page=2"); !strings.Contains(
		filtered,
		`"total":9`,
	) ||
		!strings.Contains(filtered, `"page":1`) ||
		strings.Index(filtered, "pod-0009") > strings.Index(filtered, "pod-0001") {
		t.Fatalf("filter or descending sort: %s", filtered)
	}
	detail := get("/pod-0001?namespace=demo")
	for _, field := range []string{`"account":"sa"`, `"node":"n1"`, `"role":"job"`, `"name":"guard"`, `"name":"review"`} {
		if !strings.Contains(detail, field) {
			t.Errorf("detail missing %s: %s", field, detail)
		}
	}
	batches := int32((total + 499) / 500)
	if lists.Load() != batches || summaries.Load() != batches {
		t.Fatalf("list=%d summary=%d want %d each", lists.Load(), summaries.Load(), batches)
	}
	get("?namespace=demo&refresh=true")
	if lists.Load() != 2*batches || summaries.Load() != 2*batches {
		t.Fatal("explicit refresh reused cached data")
	}
}

func TestSandboxInventoryWithoutPublication(t *testing.T) {
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/agents.kruise.io/v1alpha1/namespaces/demo/sandboxes" {
			t.Errorf("unexpected list %s", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprint(
			w,
			`{"apiVersion":"agents.kruise.io/v1alpha1","kind":"SandboxList","items":[{"metadata":{"name":"review"},"status":{"phase":"Running","sandboxIp":"10.0.0.1"}},{"metadata":{"name":"pending"}}]}`,
		); err != nil {
			t.Error(err)
		}
	}))
	defer kube.Close()
	s, err := NewServer(t.Context(), &rest.Config{Host: kube.URL}, "test", "demo", "system",
		func(context.Context) (string, error) { return "", fmt.Errorf("no agentiod") }, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, suffix := range []string{"sandboxes?namespace=demo", "sandboxes/review?namespace=demo"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/resources/"+suffix, nil))
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, `"ip":"10.0.0.1"`) || !strings.Contains(body, "no agentiod") ||
			strings.Contains(body, "unpublished") || strings.Contains(body, "unbound") {
			t.Errorf("wrong partial state %d %s", w.Code, body)
		}
	}
	for _, suffix := range []string{"unknown?namespace=demo", "sandboxes?namespace=demo&page=-2", "workloads?namespace=INVALID"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/resources/"+suffix, nil))
		if w.Code != 400 {
			t.Errorf("bad request %s: %d", suffix, w.Code)
		}
	}
}
