// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gateway

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openkruise/agentio/test/e2e"
	"github.com/openkruise/agentio/test/e2e/components/echo"
	e2econfig "github.com/openkruise/agentio/test/e2e/config"
	"github.com/openkruise/agentio/test/e2e/kube"
	"github.com/openkruise/agentio/test/e2e/suites/internal/harness"
)

func TestSecurityProfileUpstreamForwardProxy(t *testing.T) {
	environment, scope := rig.BeginScenario(t)
	ctx, cancel := e2e.Context(t, 6*time.Minute)
	defer cancel()
	namespace := resolvedAgentioConfig.Namespace
	// EPE resolves the origin while curl uses a fixed IP to enter the gateway.
	originHost := "upstream-proxy-origin." + namespace + ".svc.cluster.local"
	const proxyName = "upstream-forward-proxy"
	const updateProxyName = "upstream-forward-proxy-updated"
	const updateOriginPort = "443"
	key, certificate, ca := generateConnectProxyCertificate(t, originHost)
	e2econfig.New(scope).EvalFile(namespace, map[string]any{
		"CA":          ca,
		"Cert":        certificate,
		"Key":         key,
		"OriginImage": echo.DefaultImage,
		"ProxyImage":  resolvedAgentioConfig.ExtProcImage,
		"ProxyNames":  []string{proxyName, updateProxyName},
		"Origin":      originHost,
	}, "testdata/upstream-forward-proxy.yaml").ApplyOrFail(t, kube.CreateOnly)
	if _, err := environment.Kube.WaitReadyPods(ctx, namespace, "app=upstream-proxy-origin", 1); err != nil {
		t.Fatal(err)
	}
	proxyPods, err := environment.Kube.WaitReadyPods(ctx, namespace, "app="+proxyName, 1)
	if err != nil {
		t.Fatal(err)
	}
	proxyPod := proxyPods[0].Name
	rig.ApplyConfig(t, scope, map[string]any{"Namespace": namespace}, upstreamProxyGatewayYAML)
	policyValues := map[string]string{
		"Client":       trafficFixture.Client.Name(),
		"Host":         originHost,
		"Proxy":        "http://" + proxyName + "." + namespace + ".svc.cluster.local:3128",
		"UpdatedProxy": "",
	}
	applyProfile := func(t *testing.T, mode kube.Mode) {
		t.Helper()
		e2econfig.New(scope).
			Eval(trafficFixture.Namespace.Name(), policyValues, upstreamProxyProfileYAML).
			ApplyOrFail(t, mode)
	}
	applyProfile(t, kube.CreateOnly)

	leafPEM, _ := pem.Decode([]byte(certificate))
	leaf, err := x509.ParseCertificate(leafPEM.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	originPin := "sha256//" + base64.StdEncoding.EncodeToString(spki[:])
	for _, tc := range []struct {
		name     string
		scheme   string
		port     string
		mutation string
		status   string
	}{
		{name: "http", scheme: "http", port: "18080", mutation: "http", status: "200"},
		{name: "terminated", scheme: "https", port: "18443", mutation: "terminated", status: "200"},
		{name: "passthrough", scheme: "https", port: "19443", status: "200"},
		{name: "blocked", scheme: "http", port: "18080", status: "403"},
		{name: "policy_update_before", scheme: "https", port: updateOriginPort, mutation: "terminated", status: "200"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.scheme + "://" + originHost + ":" + tc.port + "/" + tc.name
			args := []string{
				"curl", "--silent", "--show-error", "--http1.1", "--noproxy", "*",
				"--connect-timeout", "5", "--max-time", "12", "--write-out", "\n%{http_code}",
				"--resolve", originHost + ":" + tc.port + ":192.0.2.1",
			}
			if tc.scheme == "https" {
				args = append(args, "--insecure")
			}
			if tc.name == "passthrough" {
				args = append(args, "--pinnedpubkey", originPin)
			}
			args = append(args, target)

			harness.RetryAssertion(t, time.Minute, time.Second, func() error {
				output, stderr, err := trafficFixture.Client.Exec(ctx, args)
				if err != nil {
					return fmt.Errorf("curl %s: %w: %s", target, err, stderr)
				}
				index := strings.LastIndexByte(output, '\n')
				if index < 0 || strings.TrimSpace(output[index+1:]) != tc.status {
					return fmt.Errorf("curl %s response = %q, want status %s", target, output, tc.status)
				}
				body := strings.ToLower(output[:index])
				const header = "requestheader=x-proxy-epe:"
				if tc.mutation != "" && !strings.Contains(body, header+tc.mutation) {
					return fmt.Errorf("origin did not receive the EPE mutation: %s", output)
				}
				if tc.name == "passthrough" && strings.Contains(body, header) {
					return fmt.Errorf("passthrough received an EPE mutation: %s", output)
				}
				if tc.name == "blocked" && !strings.Contains(body, "epe-forward-proxy-denied") {
					return fmt.Errorf("expected the SecurityProfile block response: %s", output)
				}
				logs, err := environment.Kube.Logs(ctx, namespace, proxyPod, "proxy", nil)
				if err != nil {
					return err
				}
				var proxyTarget string
				if tc.scheme == "https" {
					proxyTarget = "CONNECT request target " + originHost + ":" + tc.port
				} else {
					proxyTarget = "GET request target " + target
				}
				if strings.Contains(logs, proxyTarget) != (tc.name != "blocked") {
					return fmt.Errorf("unexpected proxy observation for %q: %s", proxyTarget, logs)
				}
				return nil
			})
		})
	}

	t.Run("policy_update", func(t *testing.T) {
		updatedPods, err := environment.Kube.WaitReadyPods(ctx, namespace, "app="+updateProxyName, 1)
		if err != nil {
			t.Fatal(err)
		}
		// The origin Service also serves port 443 directly, so a bypass can succeed.
		connectTarget := "CONNECT request target " + originHost + ":" + updateOriginPort
		connects := func() (int, error) {
			logs, err := environment.Kube.Logs(ctx, namespace, updatedPods[0].Name, "proxy", nil)
			return strings.Count(logs, connectTarget), err
		}

		policyValues["UpdatedProxy"] = "http://" + updateProxyName + "." + namespace + ".svc.cluster.local:3128"
		applyProfile(t, kube.ReconcileOwned)
		harness.RetryAssertion(t, time.Minute, time.Second, func() error {
			before, err := connects()
			if err != nil {
				return err
			}
			output, stderr, err := trafficFixture.Client.Exec(ctx, []string{
				"curl", "-fksS", "--noproxy", "*", "--http1.1", "--max-time", "8",
				"--pinnedpubkey", originPin,
				"--resolve", originHost + ":" + updateOriginPort + ":192.0.2.1",
				"https://" + originHost + "/proxy-update-fresh",
			})
			if err != nil || !strings.Contains(output, "URL=/proxy-update-fresh") {
				return errors.Join(
					err,
					fmt.Errorf("wait for TLS passthrough on a fresh connection, stdout=%q stderr=%q", output, stderr),
				)
			}
			seen, err := connects()
			if err != nil {
				return err
			}
			if seen != before+1 {
				return fmt.Errorf("expected a CONNECT through proxy B, got %d", seen-before)
			}
			return nil
		})
	})
}

const upstreamProxyGatewayYAML = `
apiVersion: v1
kind: ConfigMap
metadata:
  name: ` + harness.ConfigMapName + `
data:
  config: |
    egressPolicies:
    - matchCidrs: ["192.0.2.1/32"]
      policy: GATEWAY
      gateway:
        service: egress-gateway.{{ .Namespace }}.svc.cluster.local
    - policy: PASSTHROUGH
    egressGateways:
    - name: egress-gateway
      namespace: {{ .Namespace }}
      upstreamTrustBundle:
        additionalSources:
        - configMapRef: {name: upstream-proxy-origin-ca, key: ca.crt}
`

const upstreamProxyProfileYAML = `
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: upstream-forward-proxy
spec:
  selector:
    matchLabels: {app: {{ .Client }}}
  rules:
  - name: deny-before-proxy
    match:
    - domains: ["{{ .Host }}"]
      ports: [18080]
      paths: [{type: Exact, value: /blocked}]
    actions:
      block: {statusCode: 403, body: epe-forward-proxy-denied}
  - name: http-proxy
    match:
    - domains: ["{{ .Host }}"]
      ports: [18080]
      schemes: ["http"]
    actions:
      proxy: {url: "{{ .Proxy }}"}
      headerManipulation:
        set: [{name: x-proxy-epe, value: http}]
  - name: https-termination
    match:
    - domains: ["{{ .Host }}"]
      ports: [18443]
      schemes: ["https"]
    actions:
      proxy: {url: "{{ .Proxy }}"}
      headerManipulation:
        set: [{name: x-proxy-epe, value: terminated}]
  - name: deny-after-proxy
    match:
    - domains: ["{{ .Host }}"]
      ports: [18080, 18443]
    actions:
      block: {statusCode: 403, body: unexpected-post-proxy-block}
  - name: tls-passthrough
    match:
    - domains: ["{{ .Host }}"]
      ports: [19443]
    actions:
      tls: {action: Passthrough}
      proxy: {url: "{{ .Proxy }}"}
  - name: tls-policy-update
    match:
    - domains: ["{{ .Host }}"]
      ports: [443]
    actions:
{{ if .UpdatedProxy }}
      tls: {action: Passthrough}
      proxy: {url: "{{ .UpdatedProxy }}"}
{{ else }}
      proxy: {url: "{{ .Proxy }}"}
      headerManipulation:
        set: [{name: x-proxy-epe, value: terminated}]
{{ end }}
`
