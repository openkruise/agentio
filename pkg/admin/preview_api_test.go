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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apihelpers"
	extv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
)

const trafficDraft = `apiVersion: agents.kruise.io/v1alpha1
kind: TrafficPolicy
metadata: {name: outbound, namespace: agentio-system}
spec:
`

// Post a draft to the workbench using the CRD schema shipped with Agentio.
func previewDraft(t *testing.T, resource, manifest string, kubeAPI *http.ServeMux) draftReport {
	t.Helper()
	crdYAML, err := os.ReadFile("../../manifests/charts/agentio/crds/" + resource + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd extv1.CustomResourceDefinition
	if err := yaml.Unmarshal(crdYAML, &crd); err != nil {
		t.Fatal(err)
	}
	def, err := apihelpers.GetSchemaForVersion(&crd, "v1alpha1")
	if err != nil {
		t.Fatal(err)
	}
	specSchema, err := json.Marshal(def.OpenAPIV3Schema.Properties["spec"])
	if err != nil {
		t.Fatal(err)
	}
	const groupPath = "/openapi/v3/apis/agents.kruise.io/v1alpha1"
	discovery := map[string]string{
		"/openapi/v3": fmt.Sprintf(`{"paths":{"apis/agents.kruise.io/v1alpha1":{"serverRelativeURL":%q}}}`, groupPath),
		groupPath: fmt.Sprintf(`{"components":{"schemas":{"Policy":{
			"x-kubernetes-group-version-kind":[{"group":"agents.kruise.io","version":"v1alpha1","kind":%q}],
			"properties":{"spec":%s}}}}}`, crd.Spec.Names.Kind, specSchema),
	}
	for path, doc := range discovery {
		kubeAPI.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, doc); err != nil {
				t.Error(err)
			}
		})
	}
	kubeAPI.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	})
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		kubeAPI.ServeHTTP(w, r)
	}))
	defer kube.Close()
	s, err := NewServer(t.Context(), &rest.Config{Host: kube.URL}, "test", "default", "agentio-system", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"yaml": manifest})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://localhost/api/preview", bytes.NewReader(body))
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/preview returned %d: %s", w.Code, w.Body.String())
	}
	var reply struct{ Data draftReport }
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return reply.Data
}

func checkDraftCoverage(t *testing.T, report draftReport, existing bool, want []string) {
	t.Helper()
	got := report.Coverage
	if len(report.Issues) != 0 || got == nil || got.Existing != existing {
		t.Fatalf("unexpected coverage %+v or issues %v", got, report.Issues)
	}
	var rows []string
	counts := map[string]int{}
	for _, p := range got.Pods {
		rows = append(rows, p.Namespace+"/"+p.Name+"="+p.Change)
		counts[p.Change]++
	}
	if !slices.Equal(rows, want) {
		t.Errorf("pod changes = %v, want %v", rows, want)
	}
	if got.Added != counts["added"] || got.Retained != counts["retained"] || got.Removed != counts["removed"] {
		t.Errorf("coverage totals disagree with the pod changes: %+v", got)
	}
}

func TestPreviewTrafficPolicyCoverage(t *testing.T) {
	const workers = `{"matchLabels":{"app":"worker"}}`
	const blue = `{"matchLabels":{"team":"blue"}}`
	pod := func(ns, name, app, team string) metav1.PartialObjectMetadata {
		return metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			Labels:    map[string]string{"app": app, "team": team},
		}}
	}
	local := []metav1.PartialObjectMetadata{
		pod("agentio-system", "runner", "worker", "blue"),
		pod("agentio-system", "legacy", "api", "blue"),
		pod("agentio-system", "idle", "api", "green"),
		pod("agentio-system", "canary", "worker", "green"),
	}
	for _, tc := range []struct {
		name        string
		before      string
		after       string
		clusterWide bool
		rows        []string
	}{
		{"new policy", "", workers, false, []string{"agentio-system/canary=added", "agentio-system/runner=added"}},
		{"no matching pods", "", `{"matchLabels":{"app":"archiver"}}`, false, nil},
		{"replace selector", blue, workers, false, []string{
			"agentio-system/canary=added", "agentio-system/legacy=removed", "agentio-system/runner=retained",
		}},
		{"narrow root namespace baseline", "{}", workers, true, []string{
			"agentio-system/canary=retained", "agentio-system/idle=removed", "agentio-system/legacy=removed",
			"agentio-system/runner=retained", "team-b/runner=removed",
		}},
		{"expand to root namespace baseline", workers, "{}", true, []string{
			"agentio-system/canary=retained", "agentio-system/idle=added", "agentio-system/legacy=added",
			"agentio-system/runner=retained", "team-b/runner=added",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kube := http.NewServeMux()
			kube.HandleFunc("GET /apis/agents.kruise.io/v1alpha1/namespaces/agentio-system/trafficpolicies/outbound",
				func(w http.ResponseWriter, r *http.Request) {
					if tc.before == "" {
						http.NotFound(w, r)
						return
					}
					if _, err := fmt.Fprintf(w, `{"apiVersion":"agents.kruise.io/v1alpha1","kind":"TrafficPolicy",
						"metadata":{"name":"outbound","namespace":"agentio-system"},"spec":{"selector":%s,"egress":{}}}`, tc.before); err != nil {
						t.Error(err)
					}
				})
			listPath := "/api/v1/namespaces/agentio-system/pods"
			pods := local
			if tc.clusterWide {
				listPath = "/api/v1/pods"
				pods = append(slices.Clone(local), pod("team-b", "runner", "worker", "blue"))
			}
			kube.HandleFunc("GET "+listPath, func(w http.ResponseWriter, r *http.Request) {
				page := metav1.PartialObjectMetadataList{
					TypeMeta: metav1.TypeMeta{APIVersion: "meta.k8s.io/v1", Kind: "PartialObjectMetadataList"},
				}
				switch r.URL.Query().Get("continue") {
				case "":
					page.Continue, page.Items = "next", pods[:1]
				case "next":
					page.Items = pods[1:]
				default:
					t.Errorf("unexpected pod list cursor %q", r.URL.Query().Get("continue"))
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if err := json.NewEncoder(w).Encode(page); err != nil {
					t.Error(err)
				}
			})

			draft := trafficDraft + "  selector: " + tc.after + "\n  egress: {rules: [{action: allow}]}\n"
			report := previewDraft(t, "trafficpolicies", draft, kube)
			checkDraftCoverage(t, report, tc.before != "", tc.rows)
			if c := report.Coverage; c.Namespace != "agentio-system" ||
				c.BeforeGlobal != (tc.before == "{}") || c.AfterGlobal != (tc.after == "{}") {
				t.Errorf("incorrect coverage scopes: %+v", c)
			}
		})
	}
}

func TestPreviewGlobalProfileSelectsPodsAcrossNamespaces(t *testing.T) {
	const draft = `apiVersion: agents.kruise.io/v1alpha1
kind: GlobalSecurityProfile
metadata: {name: shared}
spec:
  selector:
    matchExpressions: [{key: stage, operator: In, values: [blue, green]}]
  rules:
    - name: check
      match: [{domains: [api.example.test]}]
      actions: {block: {statusCode: 403}}
`
	kube := http.NewServeMux()
	kube.HandleFunc("GET /apis/agents.kruise.io/v1alpha1/globalsecurityprofiles/shared", http.NotFound)
	kube.HandleFunc("GET /api/v1/pods", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, `{"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadataList","items":[
			{"metadata":{"namespace":"team-b","name":"runner","labels":{"stage":"green"}}},
			{"metadata":{"namespace":"team-a","name":"other","labels":{"stage":"gray"}}},
			{"metadata":{"namespace":"team-a","name":"runner","labels":{"stage":"blue"}}}
		]}`); err != nil {
			t.Error(err)
		}
	})
	checkDraftCoverage(t, previewDraft(t, "globalsecurityprofiles", draft, kube), false,
		[]string{"team-a/runner=added", "team-b/runner=added"})
}

func TestPreviewRejectsInvalidProxyRule(t *testing.T) {
	longHost := strings.Repeat(strings.Repeat("a", 63)+".", 4) + "test"
	draft := `apiVersion: agents.kruise.io/v1alpha1
kind: GlobalSecurityProfile
metadata: {name: shared}
spec:
  selector: {}
  rules:
    - name: proxy
      match: [{domains: [origin.test]}]
      actions:
        proxy: {url: "http://` + longHost + `:80"}
`
	report := previewDraft(t, "globalsecurityprofiles", draft, http.NewServeMux())
	if report.Coverage != nil || len(report.Issues) != 1 {
		t.Fatalf("unexpected preview: %+v", report)
	}
	issue := report.Issues[0]
	if issue.Path != "spec.rules[0]" || !strings.Contains(issue.Message, "proxy host is too long") {
		t.Errorf("unexpected validation issue: %+v", issue)
	}
}

func TestPreviewInvalidTrafficPolicySkipsCoverage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    string
		path    string
		message string
		line    int
	}{
		{"CRD requires a direction", "  selector: {}\n", "spec", "at least one of ingress or egress", 4},
		{"invalid peer CIDR", `  selector: {}
  egress:
    rules:
      - action: allow
        to:
          - cidr: 192.0.2.0/33`, "spec.egress.rules[0].to[0].cidr", "invalid CIDR", 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := previewDraft(t, "trafficpolicies", trafficDraft+tc.spec, http.NewServeMux())
			if report.Coverage != nil || len(report.Issues) != 1 {
				t.Fatalf("unexpected preview: %+v", report)
			}
			issue := report.Issues[0]
			if issue.Path != tc.path || issue.Line != tc.line || !strings.Contains(issue.Message, tc.message) {
				t.Errorf("unexpected validation issue: %+v", issue)
			}
		})
	}
}
