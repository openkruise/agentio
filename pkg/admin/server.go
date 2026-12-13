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
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"

	"github.com/openkruise/agentio/pkg/cache"
	"github.com/openkruise/agentio/pkg/registry/kubernetes/kruise"
)

//go:embed ui
var assets embed.FS

// Server serves the workbench UI, read-only Kubernetes queries, and Sandbox inspections.
type Server struct {
	client        dynamic.Interface
	metadata      metadata.Interface
	schemas       schemaCatalog
	inspections   *cache.Cache[string, *inspection]
	inventories   *cache.Cache[string, *resourceInventory]
	diagnosticURL func(context.Context) (string, error)
	diagnostics   http.Client
	rootNamespace string
	contextName   string
	namespace     string
	epeName       string
	metrics       metricsBackend
	logs          logsBackend
	logBackend    string
}

// NewServer connects the workbench to a Kubernetes cluster and its agentiod diagnostics endpoint.
func NewServer(
	ctx context.Context,
	config *rest.Config,
	contextName, namespace, rootNamespace string,
	diagnosticURL func(context.Context) (string, error),
	diagnosticTransport http.RoundTripper,
) (*Server, error) {
	d, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	meta, err := metadata.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	disco, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		return nil, err
	}
	inspections, err := cache.NewBuilder[string, *inspection]().WithLRU(32).Build()
	if err != nil {
		return nil, err
	}
	inventories, err := cache.NewBuilder[string, *resourceInventory]().WithLRU(8).WithTTL(30 * time.Second).Build()
	if err != nil {
		return nil, err
	}
	return &Server{
		inventories:   inventories,
		inspections:   inspections,
		client:        d,
		metadata:      meta,
		schemas:       schemaCatalog{client: disco.OpenAPIV3WithContext(ctx)},
		diagnosticURL: diagnosticURL,
		diagnostics: http.Client{
			Transport:     diagnosticTransport,
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		rootNamespace: rootNamespace,
		contextName:   contextName,
		namespace:     namespace,
		epeName:       "agentio-epe",
	}, nil
}

type response struct {
	Data  any            `json:"data,omitempty"`
	Error *metav1.Status `json:"error,omitempty"`
}

type endpoint func(*http.Request) (any, error)

func serveAPI(f endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var result response
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		data, err := f(r)
		status := http.StatusOK
		if err != nil {
			s := metav1.Status{Code: 500, Reason: metav1.StatusReasonInternalError, Message: err.Error()}
			var api apierrors.APIStatus
			if errors.As(err, &api) {
				s = api.Status()
			}
			result.Error = &s
			status = int(s.Code)
		} else {
			result.Data = data
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			slog.WarnContext(r.Context(), "write workbench response", "path", r.URL.Path, "error", err)
		}
	}
}

// Handler serves the CLI's loopback listener.
func (s *Server) Handler() http.Handler {
	return s.handler(nil)
}

// PasswordHandler serves a shared workbench authenticated by a mounted Secret.
func (s *Server) PasswordHandler(passwordFile string) (http.Handler, error) {
	login := &passwordLogin{file: passwordFile, sessions: make(map[string]time.Time)}
	if err := login.refresh(); err != nil {
		return nil, err
	}
	return s.handler(login), nil
}

func (s *Server) handler(login *passwordLogin) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/session", serveAPI(func(*http.Request) (any, error) {
		info := map[string]any{"context": s.contextName, "namespace": s.namespace, "resources": resourceTypes}
		info["systemNamespace"] = s.rootNamespace
		if s.metrics != nil || s.logs != nil {
			info["metrics"] = s.metrics != nil
			info["logs"] = s.logs != nil
			info["logBackend"] = s.logBackend
		}
		if login != nil {
			info["user"] = adminUser
		}
		return info, nil
	}))
	if s.metrics != nil {
		mux.HandleFunc("GET /api/metrics", serveAPI(func(r *http.Request) (any, error) {
			return s.metrics.sample(r.Context())
		}))
	}
	if s.logs != nil {
		mux.HandleFunc("GET /api/logs", serveAPI(func(r *http.Request) (any, error) {
			return s.logs.recent(r.Context(), r.URL.Query().Get("replica"))
		}))
	}
	mux.HandleFunc("GET /api/namespaces", serveAPI(func(r *http.Request) (any, error) {
		return s.names(r.Context(), schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}, "")
	}))
	mux.HandleFunc("GET /api/workloads", serveAPI(func(r *http.Request) (any, error) {
		ns, err := namespace(r)
		if err != nil {
			return nil, err
		}
		return s.names(r.Context(), schema.GroupVersionResource{Version: "v1", Resource: "pods"}, ns)
	}))
	mux.HandleFunc("GET /api/sandboxes", serveAPI(s.listSandboxes))
	mux.HandleFunc("GET /api/sandboxes/{name}", serveAPI(s.inlineSource))
	mux.HandleFunc("GET /api/resources/{resource}", serveAPI(s.browseResources))
	mux.HandleFunc("GET /api/resources/{resource}/{name}", serveAPI(s.browseResources))
	mux.HandleFunc("GET /api/diagnosis", serveAPI(s.diagnose))
	mux.HandleFunc("GET /api/analyze", serveAPI(s.analyze))
	mux.HandleFunc("GET /api/readiness", serveAPI(s.readiness))
	mux.HandleFunc("POST /api/preview", serveAPI(s.previewPolicy))
	mux.HandleFunc("POST /api/diagnosis", serveAPI(s.diagnose))
	mux.HandleFunc("GET /api/config", serveAPI(func(r *http.Request) (any, error) {
		var data json.RawMessage
		err := s.getDiagnostic(r.Context(), "/debug/configz?kind=AgentioConfig", &data)
		return data, err
	}))
	mux.HandleFunc("GET /api/policies/{resource}", serveAPI(s.listPolicies))
	mux.HandleFunc("GET /api/policies/{resource}/{name}", serveAPI(s.getPolicy))
	mux.HandleFunc("GET /api/schema/{resource}", serveAPI(s.getSchema))
	ui, err := fs.Sub(assets, "ui")
	if err != nil {
		panic(err)
	}
	pages := http.NewServeMux()
	pages.Handle("GET /", http.FileServerFS(ui))
	root := http.NewServeMux()
	root.Handle("/", pages)
	if login == nil {
		root.Handle("/api/", mux)
	} else {
		pages.HandleFunc(
			"GET /login",
			func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, ui, "index.html") },
		)
		root.HandleFunc(
			"GET /healthz",
			func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		)
		root.HandleFunc("POST /api/login", login.signIn)
		root.HandleFunc("POST /api/logout", login.signOut)
		root.Handle("/api/", login.require(mux))
	}
	protected := http.NewCrossOriginProtection().Handler(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A local port-forward can preserve the browser's port instead of the listener's.
		authority := url.URL{Host: r.Host}
		host := authority.Hostname()
		if login == nil && !strings.EqualFold(host, "localhost") && host != "127.0.0.1" && host != "::1" {
			http.Error(w, "unexpected host", http.StatusForbidden)
			return
		}
		w.Header().
			Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		protected.ServeHTTP(w, r)
	})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return apierrors.NewBadRequest(err.Error())
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return apierrors.NewBadRequest("expected one JSON document")
	}
	return nil
}

func resource(r *http.Request) (resourceType, error) {
	for _, t := range resourceTypes {
		if t.Resource == r.PathValue("resource") {
			return t, nil
		}
	}
	return resourceType{}, apierrors.NewBadRequest("unsupported policy resource")
}

func namespace(r *http.Request) (string, error) {
	ns := r.URL.Query().Get("namespace")
	if e := validation.IsDNS1123Label(ns); len(e) > 0 {
		return "", apierrors.NewBadRequest("invalid namespace: " + strings.Join(e, ", "))
	}
	return ns, nil
}

func validName(name string) error {
	if e := validation.IsDNS1123Subdomain(name); len(e) > 0 {
		return apierrors.NewBadRequest("invalid name: " + strings.Join(e, ", "))
	}
	return nil
}

func policyNamespace(r *http.Request, t resourceType) (string, error) {
	if t.Namespaced {
		return namespace(r)
	}
	return "", nil
}

func (s *Server) listSandboxes(r *http.Request) (any, error) {
	ns, err := namespace(r)
	if err != nil {
		return nil, err
	}
	return s.names(r.Context(), agents.GroupVersion.WithResource("sandboxes"), ns)
}

func (s *Server) inlineSource(r *http.Request) (any, error) {
	ns, err := namespace(r)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if err := validName(name); err != nil {
		return nil, err
	}
	obj, err := s.client.Resource(agents.GroupVersion.WithResource("sandboxes")).
		Namespace(ns).
		Get(r.Context(), name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	decode := r.URL.Query().Get("decode") == "true"
	source := obj.GetAnnotations()
	annotations := map[string]any{}
	for _, key := range []string{kruise.AnnotationSecurityProfile, agents.AnnotationSecurityRules, kruise.AnnotationE2BNetwork} {
		val, ok := source[key]
		if !ok {
			continue
		}
		annotations[key] = val
		if decode && val != "" {
			data, err := kruise.PolicyAnnotationJSON(val)
			if err != nil {
				// Keep the original source visible when the published policy is stale.
				slog.DebugContext(r.Context(), "display invalid sandbox annotation", "key", key, "error", err)
				continue
			}
			annotations[key] = json.RawMessage(data)
		}
	}
	return annotations, nil
}

func (s *Server) names(ctx context.Context, resource schema.GroupVersionResource, ns string) ([]string, error) {
	list, err := s.metadata.Resource(resource).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, list.Items[i].GetName())
	}
	sort.Strings(out)
	return out, nil
}

func (s *Server) listPolicies(r *http.Request) (any, error) {
	t, err := resource(r)
	if err != nil {
		return nil, err
	}
	ns, err := policyNamespace(r, t)
	if err != nil {
		return nil, err
	}
	if r.URL.Query().Get("view") != "summary" {
		return s.names(r.Context(), t.gvr(), ns)
	}
	// The table needs controller conditions. Keep the picker metadata-only
	// and avoid fetching every policy separately or returning its full spec.
	client := s.client.Resource(t.gvr()).Namespace(ns)
	rows := []map[string]any{}
	err = visitResources(r.Context(), client, 500, func(obj *unstructured.Unstructured) error {
		row := policyView(obj)
		spec, _ := row["spec"].(map[string]any)
		row["priority"] = spec["priority"]
		delete(row, "spec")
		rows = append(rows, row)
		return nil
	})
	return rows, err
}

func visitResources(
	ctx context.Context, client dynamic.ResourceInterface, limit int64, visit func(*unstructured.Unstructured) error,
) error {
	opts := metav1.ListOptions{Limit: limit}
	for {
		page, err := client.List(ctx, opts)
		if err != nil {
			return err
		}
		for i := range page.Items {
			if err := visit(&page.Items[i]); err != nil {
				return err
			}
		}
		opts.Continue = page.GetContinue()
		if opts.Continue == "" {
			return nil
		}
	}
}

func (s *Server) getPolicy(r *http.Request) (any, error) {
	t, err := resource(r)
	if err != nil {
		return nil, err
	}
	ns, err := policyNamespace(r, t)
	if err != nil {
		return nil, err
	}
	name := r.PathValue("name")
	if err := validName(name); err != nil {
		return nil, err
	}
	obj, err := s.client.Resource(t.gvr()).Namespace(ns).Get(r.Context(), name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if r.URL.Query().Get("view") == "coverage" {
		spec, _ := obj.Object["spec"].(map[string]any)
		attachment, issues := s.draftAttachment(t, metav1.ObjectMeta{Name: name, Namespace: ns},
			map[string]any{"selector": spec["selector"]}, false)
		if len(issues) != 0 {
			return nil, issues.ToAggregate()
		}
		if attachment.Target.Global {
			ns = ""
		}
		selector, err := metav1.LabelSelectorAsSelector(&attachment.Target.Selector)
		if err != nil {
			return nil, err
		}
		pods := s.metadata.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
		opts := metav1.ListOptions{LabelSelector: selector.String(), Limit: 500}
		count := 0
		for {
			page, err := pods.List(r.Context(), opts)
			if err != nil {
				return nil, err
			}
			count += len(page.Items)
			opts.Continue = page.GetContinue()
			if opts.Continue == "" {
				return count, nil
			}
		}
	}
	return policyView(obj), nil
}

func policyView(obj *unstructured.Unstructured) map[string]any {
	status, _ := obj.Object["status"].(map[string]any)
	return map[string]any{
		"name":            obj.GetName(),
		"namespace":       obj.GetNamespace(),
		"uid":             obj.GetUID(),
		"resourceVersion": obj.GetResourceVersion(),
		"generation":      obj.GetGeneration(),
		"spec":            obj.Object["spec"],
		"conditions":      status["conditions"],
	}
}

func (s *Server) getSchema(r *http.Request) (any, error) {
	t, err := resource(r)
	if err != nil {
		return nil, err
	}
	return s.schemas.get(r.Context(), t)
}

func (s *Server) getDiagnostic(ctx context.Context, path string, out any) error {
	base, err := s.diagnosticURL(ctx)
	if err != nil {
		return apierrors.NewServiceUnavailable(err.Error())
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	reply, err := s.diagnostics.Do(request)
	if err != nil {
		return apierrors.NewServiceUnavailable(err.Error())
	}
	defer func() {
		if err := reply.Body.Close(); err != nil {
			slog.WarnContext(ctx, "close agentiod response", "path", path, "error", err)
		}
	}()
	if reply.StatusCode != http.StatusOK {
		msg, err := io.ReadAll(io.LimitReader(reply.Body, 8192))
		if err != nil {
			return err
		}
		return &apierrors.StatusError{
			ErrStatus: metav1.Status{
				Code:    int32(reply.StatusCode),
				Reason:  "Agentiod",
				Message: fmt.Sprintf("agentiod HTTP %d: %s", reply.StatusCode, strings.TrimSpace(string(msg))),
			},
		}
	}
	return json.NewDecoder(reply.Body).Decode(out)
}
