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

	"github.com/openkruise/agentio/test/e2e"
	e2econfig "github.com/openkruise/agentio/test/e2e/config"
	"github.com/openkruise/agentio/test/e2e/kube"
	"github.com/openkruise/agentio/test/e2e/suites/internal/harness"
)

// TestEPEHTTPCallout drives curl -> ztunnel -> Envoy -> EPE -> HTTP provider
// and origin, using candidate images and public CRDs in the sidecar test environment.
// Readiness is checked through the same gateway path as the callout requests.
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
		phases       string
		originCalled bool
	}{
		{
			"dual-body", "SecurityProfile", "mutate",
			`{"headers":{"enabled":true,"filter":{"allowList":["X-Visible"]}},"body":{"enabled":true,"maxBytes":3}}`,
			`{"headers":{"enabled":true,"filter":{"denyList":["Set-Cookie"]}},"body":{"enabled":true,"maxBytes":5}}`,
			"Block", 200, "changed by callout", "request,response", true,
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
			"request,response",
			true,
		},
		{"response-only", "SecurityProfile", "continue", "", `{}`, "Block", 200, "12345", "response", true},
		{
			"deny",
			"SecurityProfile",
			"respond",
			`{"body":{"enabled":true}}`,
			`{}`,
			"Allow",
			403,
			"blocked by callout",
			"request",
			false,
		},
		{"error-block", "SecurityProfile", "status", `{}`, "", "Block", 500, "", "request", false},
		{"error-allow", "SecurityProfile", "status", `{}`, "", "Allow", 200, "12345", "request", true},
		{"error-ignore", "SecurityProfile", "status", `{}`, "", "Ignore", 200, "12345", "request", true},
		{
			"request-limit", "SecurityProfile", "mutate", `{"body":{"enabled":true,"maxBytes":2}}`, "",
			"Block", 500, "", "", false,
		},
		{
			"response-limit", "SecurityProfile", "continue", `{}`, `{"body":{"enabled":true,"maxBytes":4}}`,
			"Block", 500, "", "request", true,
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
			waitForCalloutProfile(t, origin, profileName)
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
				RequestID     string              `json:"requestId"`
				Invocations   []calloutInvocation `json:"invocations"`
				OriginCalls   int                 `json:"originCalls"`
				OriginBody    string              `json:"originBody"`
				OriginHeaders http.Header         `json:"originHeaders"`
			}
			if err := readCalloutJSON(ctx, observer+"/observations/"+tc.Name, &observation); err != nil {
				t.Fatal(err)
			}
			var phases []string
			if tc.phases != "" {
				phases = strings.Split(tc.phases, ",")
			}
			if (observation.RequestID != "") != (len(phases) > 0) || (observation.OriginCalls > 0) != tc.originCalled {
				t.Fatalf("X-Request-ID=%q origin calls=%d, want phases %v and origin=%t",
					observation.RequestID, observation.OriginCalls, phases, tc.originCalled,
				)
			}
			if len(observation.Invocations) != len(phases) {
				t.Fatalf("invocations = %+v, want phases %v", observation.Invocations, phases)
			}
			for i, inv := range observation.Invocations {
				phase := phases[i]
				if (inv.Request != nil) != (phase == "request") || (inv.Response != nil) != (phase == "response") {
					t.Fatalf("invocation %d = %+v, want %s invocation", i, inv, phase)
				}
				if inv.Subject.Workload.Namespace != trafficFixture.Namespace.Name() {
					t.Fatalf("workload metadata = %+v", inv.Subject.Workload)
				}
				verifyCalloutDisclosure(t, tc.Name, phase, inv)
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
		func(t *testing.T) { testDeployedCalloutTransport(t, environment, scope, name, observer, origin) },
	)
}

type calloutMessage struct {
	Headers map[string][]string `json:"headers"`
	Body    *[]byte             `json:"bodyBase64"`
}

type calloutInvocation struct {
	Request  *calloutMessage `json:"request"`
	Response *calloutMessage `json:"response"`
	Subject  struct {
		Workload struct {
			Namespace string `json:"namespace"`
		} `json:"workload"`
	} `json:"subject"`
}

// An independent rule in the same profile confirms xDS delivery without
// invoking the callout or letting a missing fail-open policy pass.
func waitForCalloutProfile(t *testing.T, origin, profile string) {
	t.Helper()
	harness.RetryAssertion(t, time.Minute, time.Second, func() error {
		stdout, stderr, err := trafficFixture.Client.Exec(t.Context(), []string{
			"curl", "-sS", "--max-time", "10", "--noproxy", "*", "-w", "\n%{http_code}", origin + "/ready/" + profile,
		})
		if err != nil {
			return fmt.Errorf("probe %s: %w: %s", profile, err, stderr)
		}
		if stdout != profile+"\n418" {
			return fmt.Errorf("waiting for %s, got %q", profile, stdout)
		}
		return nil
	})
}

func verifyCalloutDisclosure(t *testing.T, name, phase string, inv calloutInvocation) {
	t.Helper()
	message := inv.Response
	if inv.Request != nil {
		message = inv.Request
	}
	if name != "dual-body" && name != "deny" {
		if len(message.Headers) != 0 || message.Body != nil {
			t.Errorf("%s disclosed content in a metadata-only callout: %+v", phase, message)
		}
		return
	}
	wantBody := "abc"
	if phase == "response" {
		wantBody = "12345"
	}
	if message.Body == nil || string(*message.Body) != wantBody {
		t.Errorf("%s body = %v, want %q", phase, message.Body, wantBody)
	}
	if name == "dual-body" {
		if phase == "request" && (len(message.Headers) != 1 ||
			!slices.Equal(message.Headers["x-visible"], []string{"visible"})) {
			t.Errorf("forwarded request headers = %v", message.Headers)
		}
		if phase == "response" && (message.Headers["set-cookie"] != nil ||
			!slices.Equal(message.Headers["x-public"], []string{"public"})) {
			t.Errorf("forwarded response headers = %v", message.Headers)
		}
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
  - name: ready
    match:
    - domains: ["*"]
      paths: [{type: Exact, value: /ready/{{ .Name }}}]
    actions:
      block: {statusCode: 418, body: {{ .Name }}}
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
    - --security-profile-source=xds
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
