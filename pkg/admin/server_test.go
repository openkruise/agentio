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
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"k8s.io/client-go/rest"
)

func TestWorkbenchLocalOrigins(t *testing.T) {
	h := (&Server{}).Handler()
	for _, tc := range []struct {
		host   string
		origin string
		want   int
	}{
		{"127.0.0.1:18765", "http://127.0.0.1:18765", http.StatusBadRequest},
		{"localhost:18765", "http://localhost:18765", http.StatusBadRequest},
		{"localhost:58365", "http://localhost:58365", http.StatusBadRequest},
		{"[::1]:58365", "http://[::1]:58365", http.StatusBadRequest},
		{"localhost:58365", "http://localhost:18765", http.StatusForbidden},
		{"workbench.example:58365", "http://workbench.example:58365", http.StatusForbidden},
	} {
		t.Run(tc.host+" from "+tc.origin, func(t *testing.T) {
			r := httptest.NewRequest(
				http.MethodPost,
				"http://"+tc.host+"/api/diagnosis?name=example&namespace=demo",
				strings.NewReader(`{}`),
			)
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestReadOnlyPolicyAPI(t *testing.T) {
	const objectURL = "/apis/agents.kruise.io/v1alpha1/namespaces/demo/securityprofiles/guard"
	const groupURL = "/openapi/v3/apis/agents.kruise.io/v1alpha1"
	const obj = `{"apiVersion":"agents.kruise.io/v1alpha1","kind":"SecurityProfile","metadata":{"name":"guard","namespace":"demo","resourceVersion":"7","generation":2,"labels":{"owner":"keep"}},"spec":{"priority":1}}`
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected Kubernetes write %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/openapi/v3":
			if _, err := fmt.Fprintf(
				w,
				`{"paths":{"apis/agents.kruise.io/v1alpha1":{"serverRelativeURL":"%s?hash=1"}}}`,
				groupURL,
			); err != nil {
				t.Error(err)
			}
		case groupURL:
			if _, err := fmt.Fprint(
				w,
				`{"components":{"schemas":{"Profile":{"x-kubernetes-group-version-kind":[{"group":"agents.kruise.io","version":"v1alpha1","kind":"SecurityProfile"}],"properties":{"spec":{"$ref":"#/components/schemas/Spec"}}},"Spec":{"type":"object","properties":{"priority":{"type":"integer"}}}}}}`,
			); err != nil {
				t.Error(err)
			}
		case objectURL:
			if _, err := fmt.Fprint(w, obj); err != nil {
				t.Error(err)
			}
		case "/apis/agents.kruise.io/v1alpha1/namespaces/demo/sandboxes/app":
			if _, err := fmt.Fprint(w, `{
				"apiVersion":"agents.kruise.io/v1alpha1","kind":"Sandbox",
				"metadata":{"annotations":{
					"agents.kruise.io/security-profile":"rules:\n  - name: guard\n",
					"agents.kruise.io/e2b-network":"{"
				}}
			}`); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected Kubernetes request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer kube.Close()
	s, err := NewServer(t.Context(), &rest.Config{Host: kube.URL}, "test", "demo", "agentio-system", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, tc := range []struct {
		method string
		path   string
		status int
		body   string
	}{
		{"GET", "/api/policies/securityprofiles/guard?namespace=demo", 200, `"priority":1`},
		{"GET", "/api/schema/securityprofiles", 200, `"type":"integer"`},
		{"GET", "/api/sandboxes/app?namespace=demo", 200, `"rules:\n  - name: guard\n"`},
		{"GET", "/api/sandboxes/app?namespace=demo&decode=true", 200, `"rules":[{"name":"guard"}]`},
		{"GET", "/api/sandboxes/app?namespace=demo&decode=true", 200, `"agents.kruise.io/e2b-network":"{"`},
		{"POST", "/api/policies/securityprofiles/guard?namespace=demo", 405, ""},
		{"PUT", "/api/policies/securityprofiles/guard?namespace=demo", 405, ""},
		{"DELETE", "/api/policies/securityprofiles/guard?namespace=demo", 405, ""},
		{"POST", "/api/drafts/securityprofiles/save?namespace=demo", 404, ""},
		{"POST", "/api/drafts/securityprofiles/preflight?namespace=demo", 404, ""},
	} {
		r := httptest.NewRequest(tc.method, "http://localhost:8080"+tc.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.body) {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestPickerListsUseMetadataAndScope(t *testing.T) {
	const group = "/apis/agents.kruise.io/v1alpha1"
	paths := map[string]string{
		"/api/workloads?namespace=demo":                       "/api/v1/namespaces/demo/pods",
		"/api/namespaces":                                     "/api/v1/namespaces",
		"/api/sandboxes?namespace=demo":                       group + "/namespaces/demo/sandboxes",
		"/api/policies/securityprofiles?namespace=demo":       group + "/namespaces/demo/securityprofiles",
		"/api/policies/globalsecurityprofiles?namespace=demo": group + "/globalsecurityprofiles",
	}
	requested := make(chan string, 1)
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested <- r.URL.Path
		if r.Method != "GET" || !strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList") {
			t.Errorf("unexpected discovery: %s %s %s", r.Method, r.URL, r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprint(
			w,
			`{"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadataList","items":[{"metadata":{"name":"zebra"}},{"metadata":{"name":"alpha"}}]}`,
		); err != nil {
			t.Error(err)
		}
	}))
	defer kube.Close()
	s, err := NewServer(t.Context(), &rest.Config{Host: kube.URL}, "test", "demo", "agentio-system", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for path, kubePath := range paths {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost"+path, nil))
		var result struct{ Data []string }
		if err := json.Unmarshal(
			w.Body.Bytes(),
			&result,
		); err != nil || w.Code != 200 ||
			!slices.Equal(result.Data, []string{"alpha", "zebra"}) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if got := <-requested; got != kubePath {
			t.Errorf("%s requested %s, want %s", path, got, kubePath)
		}
	}
}
