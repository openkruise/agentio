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

package epe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/openkruise/agentio/test/e2e"
	e2econfig "github.com/openkruise/agentio/test/e2e/config"
	"github.com/openkruise/agentio/test/e2e/kube"
	"github.com/openkruise/agentio/test/e2e/suites/internal/harness"
)

// TestEPEHTTPCallout drives curl -> ztunnel -> Envoy -> EPE -> HTTP provider
// and origin, using candidate images and public CRDs in the sidecar test environment.
// Port-forwarding is used only to inspect observations and readiness.
func TestEPEHTTPCallout(t *testing.T) {
	environment, scope := rig.BeginScenario(t)
	namespace := resolvedAgentioConfig.Namespace
	const name = "epe-httpcallout"
	ctx, cancel := e2e.Context(t, 8*time.Minute)
	defer cancel()
	// A per-case provider URL lets the fixture identify a response-only callout.
	cases := []struct {
		Name         string
		kind         string
		Endpoint     string
		request      string
		response     string
		strategy     string
		status       int
		body         string
		events       string
		originCalled bool
	}{
		{
			"dual-body", "SecurityProfile", "mutate",
			`{"headers":{"enabled":true,"filter":{"allowList":["X-Visible"]}},"body":{"enabled":true,"maxBytes":3}}`,
			`{"headers":{"enabled":true,"filter":{"denyList":["Set-Cookie"]}},"body":{"enabled":true,"maxBytes":5}}`,
			"Block", 200, "changed by callout", "request_headers,request_body,response_headers,response_body", true,
		},
		{
			"global-metadata",
			"GlobalSecurityProfile",
			"continue",
			`{}`,
			`{}`,
			"Block",
			200,
			"12345",
			"request_headers,response_headers",
			true,
		},
		{"response-only", "SecurityProfile", "continue", "", `{}`, "Block", 200, "12345", "response_headers", true},
		{
			"deny",
			"SecurityProfile",
			"respond",
			`{"body":{"enabled":true}}`,
			`{}`,
			"Allow",
			403,
			"blocked by callout",
			"request_headers",
			false,
		},
		{"error-block", "SecurityProfile", "status", `{}`, "", "Block", 500, "", "request_headers", false},
		{"error-allow", "SecurityProfile", "status", `{}`, "", "Allow", 200, "12345", "request_headers", true},
		{"error-ignore", "SecurityProfile", "status", `{}`, "", "Ignore", 200, "12345", "request_headers", true},
		{
			"request-limit", "SecurityProfile", "mutate", `{"body":{"enabled":true,"maxBytes":2}}`, "",
			"Block", 500, "", "request_headers", false,
		},
		{
			"response-limit", "SecurityProfile", "continue", `{}`, `{"body":{"enabled":true,"maxBytes":4}}`,
			"Block", 500, "", "request_headers,response_headers", true,
		},
	}
	e2econfig.New(scope).Eval(namespace, map[string]any{
		"Name":         name,
		"Namespace":    namespace,
		"EPEImage":     resolvedAgentioConfig.EPEImage,
		"FixtureImage": resolvedAgentioConfig.ExtProcImage,
		"Cases":        cases,
	}, httpCalloutDatapathYAML).ApplyOrFail(t, kube.CreateOnly)
	for _, selector := range []string{"app=" + name, "app=" + name + "-http"} {
		if _, err := environment.Kube.WaitReadyPods(ctx, namespace, selector, 1); err != nil {
			t.Fatal(err)
		}
	}
	admin := "http://" + epeForwardPort(t, environment, namespace, name, 15000)
	observer := "http://" + epeForwardPort(t, environment, namespace, name+"-http", 8080)
	origin := "http://" + name + "-http." + namespace + ".svc.cluster.local:8080"
	applyEPEProviderConfig(t, scope, name)

	for _, tc := range cases {
		if !t.Run(tc.Name, func(t *testing.T) {
			path := "/origin/" + tc.Name
			profileName := name + "-" + tc.Name
			action := map[string]any{
				"provider":     map[string]string{"name": tc.Name},
				"failStrategy": tc.strategy,
			}
			if tc.request != "" {
				action["request"] = json.RawMessage(tc.request)
			}
			if tc.response != "" {
				action["response"] = json.RawMessage(tc.response)
			}
			encoded, err := json.Marshal(action)
			if err != nil {
				t.Fatal(err)
			}
			profileNamespace := trafficFixture.Namespace.Name()
			if tc.kind == "GlobalSecurityProfile" {
				profileNamespace = ""
			}
			e2econfig.New(scope).Eval(profileNamespace, map[string]any{
				"Kind":   tc.kind,
				"Name":   profileName,
				"Client": trafficFixture.Client.Name(),
				"Path":   path,
				"Action": string(encoded),
			}, httpCalloutProfileYAML).ApplyOrFail(t, kube.CreateOnly)
			// Wait on the compiled store, not the API object: a rejected or not-yet-
			// observed profile must never make a fail-open case pass accidentally.
			harness.RetryAssertion(t, time.Minute, time.Second, func() error {
				var listing struct {
					Profiles []struct {
						Name string `json:"name"`
					} `json:"profiles"`
				}
				if err := readCalloutJSON(ctx, admin+"/debug/profiles", &listing); err != nil {
					return err
				}
				for _, p := range listing.Profiles {
					if p.Name == profileName {
						return nil
					}
				}
				return fmt.Errorf("EPE has not compiled %s", profileName)
			})
			request := func() (err error) {
				stdout, stderr, err := trafficFixture.Client.Exec(ctx, []string{
					"curl",
					"--silent",
					"--show-error",
					"--max-time",
					"15",
					"--noproxy",
					"*",
					"--include",
					"--raw",
					"--header",
					"x-visible: visible",
					"--header",
					"authorization: request-secret",
					"--data-binary",
					"abc",
					origin + path,
				})
				if err != nil {
					return fmt.Errorf("curl: %w: %s", err, stderr)
				}
				response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(stdout)), nil)
				if err != nil {
					return fmt.Errorf("parse HTTP response: %w: %s", err, stdout)
				}
				defer func() { err = errors.Join(err, response.Body.Close()) }()
				body, err := io.ReadAll(response.Body)
				if err != nil {
					return err
				}
				if response.StatusCode != tc.status || tc.body != "" && string(body) != tc.body {
					return fmt.Errorf("status/body = %d %q, want %d %q", response.StatusCode, body, tc.status, tc.body)
				}
				if tc.status == 200 && response.Header.Get("X-Origin-Policy") != profileName {
					return fmt.Errorf("origin did not receive the profile's header mutation: %s", stdout)
				}
				if tc.Name == "dual-body" && response.Header.Get("X-Callout-Verdict") != "clean" {
					return fmt.Errorf("response mutation missing: %s", stdout)
				}
				return nil
			}
			if tc.Name == "dual-body" {
				// The first positive result also proves gateway configuration convergence.
				harness.RetryAssertion(t, time.Minute, time.Second, request)
			} else if err := request(); err != nil {
				t.Fatal(err)
			}
			var observation struct {
				RequestID     string            `json:"requestId"`
				Events        []json.RawMessage `json:"events"`
				OriginCalls   int               `json:"originCalls"`
				OriginBody    string            `json:"originBody"`
				OriginHeaders http.Header       `json:"originHeaders"`
			}
			if err := readCalloutJSON(ctx, observer+"/observations/"+tc.Name, &observation); err != nil {
				t.Fatal(err)
			}
			if observation.RequestID == "" || (observation.OriginCalls > 0) != tc.originCalled {
				t.Fatalf(
					"X-Request-ID=%q origin calls=%d, wanted origin=%t",
					observation.RequestID,
					observation.OriginCalls,
					tc.originCalled,
				)
			}
			names := strings.Split(tc.events, ",")
			if len(observation.Events) != len(names) {
				t.Fatalf("event sequence = %s, want %v", observation.Events, names)
			}
			for i, raw := range observation.Events {
				event := new(ext.ProcessingRequest)
				if err := protojson.Unmarshal(raw, event); err != nil {
					t.Fatal(err)
				}
				msg := event.ProtoReflect()
				kind := msg.WhichOneof(msg.Descriptor().Oneofs().ByName("request"))
				if kind == nil || string(kind.Name()) != names[i] {
					t.Fatalf("event %d = %s, want %s", i, raw, names[i])
				}
				who := event.GetMetadataContext().GetFilterMetadata()["agentio.callout"].GetFields()["subject"].GetStructValue()
				workload := who.GetFields()["workload"].GetStructValue()
				if workload.GetFields()["namespace"].GetStringValue() != trafficFixture.Namespace.Name() {
					t.Fatalf("workload metadata = %v", workload)
				}
				verifyCalloutDisclosure(t, tc.Name == "dual-body", event)
			}
			if tc.Name == "dual-body" {
				if observation.OriginBody != "changed by callout" ||
					observation.OriginHeaders.Get("X-Callout-Verdict") != "clean" {
					t.Fatalf("origin did not receive request mutations: %+v", observation)
				}
			} else if tc.originCalled && observation.OriginBody != "abc" {
				t.Fatalf("origin body=%q, want unchanged abc", observation.OriginBody)
			}
		}) {
			t.FailNow()
		}
	}
	t.Run(
		"transport-lifecycle",
		func(t *testing.T) { testDeployedCalloutTransport(t, environment, scope, name, admin, observer, origin) },
	)
}

func verifyCalloutDisclosure(t *testing.T, dualBody bool, event *ext.ProcessingRequest) {
	t.Helper()
	var headers *ext.HttpHeaders
	switch value := event.Request.(type) {
	case *ext.ProcessingRequest_RequestHeaders:
		headers = value.RequestHeaders
	case *ext.ProcessingRequest_ResponseHeaders:
		headers = value.ResponseHeaders
	case *ext.ProcessingRequest_RequestBody:
		if string(value.RequestBody.Body) != "abc" || !value.RequestBody.EndOfStream {
			t.Errorf("request body = %v", value.RequestBody)
		}
		return
	case *ext.ProcessingRequest_ResponseBody:
		if string(value.ResponseBody.Body) != "12345" || !value.ResponseBody.EndOfStream {
			t.Errorf("response body = %v", value.ResponseBody)
		}
		return
	}
	ordinary := make(http.Header)
	for _, h := range headers.GetHeaders().GetHeaders() {
		if !strings.HasPrefix(h.Key, ":") {
			ordinary.Add(h.Key, string(h.RawValue))
		}
	}
	if !dualBody && len(ordinary) != 0 {
		t.Fatalf("metadata-only event disclosed ordinary headers: %v", ordinary)
	}
	if dualBody && event.GetRequestHeaders() != nil &&
		(len(ordinary) != 1 || !slices.Equal(ordinary.Values("X-Visible"), []string{"visible"})) {
		t.Errorf("request allowlist disclosed %v", ordinary)
	}
	if dualBody && event.GetResponseHeaders() != nil &&
		(ordinary.Values("Set-Cookie") != nil || !slices.Equal(ordinary.Values("X-Public"), []string{"public"})) {
		t.Errorf("response denylist disclosed %v", ordinary)
	}
}

func readCalloutJSON(ctx context.Context, endpoint string, out any) (err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, response.Body.Close()) }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", endpoint, response.Status)
	}
	return json.NewDecoder(response.Body).Decode(out)
}

const httpCalloutProfileYAML = `
apiVersion: agents.kruise.io/v1alpha1
kind: {{ .Kind }}
metadata:
  name: {{ .Name }}
spec:
  selector:
    matchLabels: {app: {{ .Client }}}
  rules:
  - name: scan
    match:
    - domains: ["*"]
      paths: [{type: Exact, value: {{ .Path }}}]
    actions:
      headerManipulation:
        set: [{name: x-policy, value: {{ .Name }}}]
      httpCallout: {{ .Action }}
`

const httpCalloutDatapathYAML = `
apiVersion: v1
kind: Service
metadata:
  name: {{ .Name }}-http
spec:
  selector: {app: {{ .Name }}-http}
  ports: [{name: http, port: 8080, targetPort: 8080}]
---
apiVersion: v1
kind: Pod
metadata:
  name: {{ .Name }}-http
  labels: {app: {{ .Name }}-http, agentio.kruise.io/dataplane-mode: none}
spec:
  containers:
  - name: http
    image: {{ .FixtureImage }}
    args: ["-http-callout-port=8080", "-h2c", "-http2-max-streams=4"]
    readinessProbe:
      tcpSocket: {port: 8080}
      periodSeconds: 1
    resources:
      requests: {cpu: 10m, memory: 32Mi}
      limits: {cpu: 500m, memory: 128Mi}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Name }}
data:
  config: |
    extensionProviders:
    - name: transport
      httpCallout: {url: "http://{{ .Name }}-http.{{ .Namespace }}.svc.cluster.local:8080/continue", timeout: 30s, protocol: HTTP2, http2: {maxConcurrentStreams: 32}, connectionPool: {maxConnections: 8}}
{{- range .Cases }}
    - name: {{ .Name }}
      httpCallout: {url: "http://{{ $.Name }}-http.{{ $.Namespace }}.svc.cluster.local:8080/{{ .Endpoint }}?case={{ .Name }}", timeout: 2s}
{{- end }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ .Name }}
spec:
  selector: {app: {{ .Name }}}
  ports: [{name: grpc, port: 9002, targetPort: 9002}]
---
apiVersion: v1
kind: Pod
metadata:
  name: {{ .Name }}
  labels: {app: {{ .Name }}, agentio.kruise.io/dataplane-mode: none}
spec:
  serviceAccountName: agentio-epe
  containers:
  - name: epe
    image: {{ .EPEImage }}
    args:
    - -namespace={{ .Namespace }}
    - -fail-closed-on-missing-identity=true
    - -enable-debug=true
    - --xds-address=agentiod.{{ .Namespace }}.svc:15012
    - --xds-root-path=/var/run/xds-root/root-cert.pem
    - --xds-token-path=/var/run/xds-token/token
    env:
    - {name: AGENTIO_CONFIGMAP_NAME, value: {{ .Name }}}
    - {name: AGENTIO_PRIMARY_CONFIGMAP_NAME, value: {{ .Name }}-primary}
    - name: POD_NAME
      valueFrom: {fieldRef: {fieldPath: metadata.name}}
    - name: POD_NAMESPACE
      valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
    - name: POD_UID
      valueFrom: {fieldRef: {fieldPath: metadata.uid}}
    - name: POD_IP
      valueFrom: {fieldRef: {fieldPath: status.podIP}}
    volumeMounts:
    - {name: roots, mountPath: /var/run/xds-root, readOnly: true}
    - {name: token, mountPath: /var/run/xds-token, readOnly: true}
    readinessProbe:
      grpc: {port: 9003}
      periodSeconds: 1
    resources:
      requests: {cpu: 100m, memory: 128Mi}
      limits: {cpu: "1", memory: 512Mi}
  volumes:
  - name: roots
    configMap: {name: agentio-ca-root-cert}
  - name: token
    projected:
      sources:
      - serviceAccountToken:
          audience: agentio-ca
          expirationSeconds: 3600
          path: token
`
