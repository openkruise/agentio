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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/openkruise/agentio/test/e2e/components/hbone"
	"github.com/openkruise/agentio/test/e2e/kube"
	"github.com/openkruise/agentio/test/e2e/suites/internal/harness"
)

func sandboxHTTPRules(marker string, status int) string {
	return fmt.Sprintf(`[
  {"name":"block","match":[{"domains":["*"],"paths":[{"type":"Exact","value":"/sandbox-block"}]}],
   "actions":{"block":{"statusCode":%d,"body":%q}}},
  {"name":"mutate","match":[{"domains":["*"],"paths":[{"type":"Exact","value":"/sandbox-mutate"}]}],
   "actions":{"headerManipulation":{"set":[{"name":"x-sandbox-policy","value":%q}]}}}
]`, status, marker, marker)
}

func TestSandboxInlineHTTPPolicies(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	caller := f.caller(t, "sandbox-http", true)
	f.rules(t, caller, sandboxHTTPRules("sandbox-http-enforced", 451))
	for _, id := range []string{caller.id, ""} {
		if !t.Run(fmt.Sprintf("id=%q", id), func(t *testing.T) {
			f.check(t, caller, id, "/sandbox-block", false, 451, "sandbox-http-enforced")
			f.check(
				t,
				caller,
				id,
				"/sandbox-mutate",
				false,
				http.StatusOK,
				"RequestHeader=X-Sandbox-Policy:sandbox-http-enforced",
			)
			f.check(t, caller, id, "/sandbox-control", false, http.StatusOK, "Hostname=")
			// The HTTP block also proves EPE receives identity after TLS termination.
			reply := f.check(t, caller, id, "/sandbox-block", true, 451, "sandbox-http-enforced")
			if _, err := reply.peer.Verify(
				x509.VerifyOptions{Roots: f.mitmRoots, DNSName: trafficFixture.Server.Address()},
			); err != nil {
				t.Fatalf("terminated TLS certificate: %v", err)
			}
		}) {
			return
		}
	}
}

func TestSandboxWebSocketTLS(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	f.useTrustedE2BOrigin(t)
	caller := f.caller(t, "sandbox-wss", true)
	f.rules(t, caller, sandboxHTTPRules("wss-enforced", http.StatusForbidden))

	// Wait for policy propagation, then prove the same origin negotiates h2
	// for ordinary HTTPS. Forcing all TLS traffic to HTTP/1.1 must fail here.
	const marker = "RequestHeader=X-Sandbox-Policy:wss-enforced"
	f.check(t, caller, caller.id, "/sandbox-mutate", true, http.StatusOK, marker)
	f.check(t, caller, caller.id, "/sandbox-control", true, http.StatusOK, "Proto=HTTP/2.0")

	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{ServerName: f.serverName, RootCAs: f.mitmRoots, NextProtos: []string{"http/1.1"}},
		NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			headers := http.Header{"X-Agentio-Sandbox-Id": {caller.id}}
			conn, status, err := hbone.Dial(ctx, f.gateway, net.JoinHostPort(f.serverIP, "443"), caller.tls, headers)
			if err == nil && status != http.StatusOK {
				return nil, fmt.Errorf("HBONE CONNECT returned %d", status)
			}
			return conn, err
		},
	}
	// The Istio echo server uses Testwebsocket to select its frame echo handler.
	headers := http.Header{"Testwebsocket": {"enabled"}, "X-Sandbox-Policy": {"must-be-replaced"}}
	t.Run("upgrade and exchange frames", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
		defer cancel()
		ws, _, err := dialer.DialContext(ctx, "wss://"+f.serverName+"/sandbox-mutate", headers)
		if err != nil {
			t.Fatal(err)
		}
		defer ws.Close() //nolint:errcheck // The echo server closes after its reply.
		const message = "agentio-wss-probe"
		if err := ws.WriteMessage(websocket.TextMessage, []byte(message)); err != nil {
			t.Fatal(err)
		}
		_, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Proto=HTTP/1.1", marker, message} {
			if !bytes.Contains(data, []byte(want)) {
				t.Fatalf("WebSocket reply %q missing %q", data, want)
			}
		}
	})
	t.Run("block before upgrade", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
		defer cancel()
		ws, resp, err := dialer.DialContext(ctx, "wss://"+f.serverName+"/sandbox-block", headers)
		if err == nil {
			ws.Close() //nolint:errcheck // Unexpected upgrade.
			t.Fatal("blocked request upgraded to WebSocket")
		}
		if !errors.Is(err, websocket.ErrBadHandshake) || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected blocked WebSocket handshake, got response %v, error %v", resp, err)
		}
		defer resp.Body.Close() //nolint:errcheck // Buffered handshake response.
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "wss-enforced" {
			t.Fatalf("expected policy rejection, got body %q, error %v", body, err)
		}
	})
}

func TestSandboxInlineTLSPolicies(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	caller := f.caller(t, "sandbox-tls", true)
	baseline := f.check(t, caller, caller.id, "/sandbox-control", true, http.StatusOK, "Hostname=")
	for _, action := range []string{"Deny", "Passthrough"} {
		f.rules(
			t,
			caller,
			fmt.Sprintf(
				`[{"name":"tls","match":[{"domains":[%q],"ports":[443]}],"actions":{"tls":{"action":%q}}}]`,
				trafficFixture.Server.Address(),
				action,
			),
		)
		for _, id := range []string{caller.id, ""} {
			if !t.Run(fmt.Sprintf("%s/id=%q", action, id), func(t *testing.T) {
				if action == "Deny" {
					harness.RetryAssertion(t, 90*time.Second, time.Second, func() error {
						for range 3 {
							ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
							response, err := f.request(ctx, caller, id, "/sandbox-control", "443", true)
							budgetError := ctx.Err()
							cancel()
							if budgetError != nil {
								return budgetError
							}
							if response.connect != http.StatusOK || !sandboxTLSRejected(err) {
								return fmt.Errorf(
									"expected TLS policy rejection after CONNECT, got CONNECT=%d, HTTP=%d, error=%w",
									response.connect,
									response.status,
									err,
								)
							}
						}
						return nil
					})
				} else {
					response := f.check(t, caller, id, "/sandbox-control", true, http.StatusOK, "Hostname=")
					if !bytes.Equal(response.peer.Raw, baseline.peer.Raw) {
						t.Fatal("TLS passthrough replaced the origin certificate")
					}
				}
				// The same TLS host on 9443 must not match the 443-only rule.
				harness.RetryAssertion(t, time.Minute, time.Second, func() error {
					ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
					defer cancel()
					response, err := f.request(ctx, caller, id, "/sandbox-control", "9443", true)
					if err != nil {
						return err
					}
					if response.connect != http.StatusOK || response.status != http.StatusOK ||
						!bytes.Equal(response.peer.Raw, baseline.peer.Raw) {
						return fmt.Errorf(
							"unmatched TLS port: CONNECT=%d HTTP=%d, want origin passthrough",
							response.connect,
							response.status,
						)
					}
					return nil
				})
				f.check(t, caller, id, "/sandbox-control", false, http.StatusOK, "Hostname=")
			}) {
				return
			}
		}
	}
	f.rules(t, caller, sandboxHTTPRules("sandbox-tls-terminated", 451))
	for _, id := range []string{caller.id, ""} {
		reply := f.check(t, caller, id, "/sandbox-block", true, 451, "sandbox-tls-terminated")
		if bytes.Equal(reply.peer.Raw, baseline.peer.Raw) {
			t.Fatal("HTTP policy did not terminate TLS")
		}
		if _, err := reply.peer.Verify(
			x509.VerifyOptions{Roots: f.mitmRoots, DNSName: trafficFixture.Server.Address()},
		); err != nil {
			t.Fatalf("TLS termination certificate: %v", err)
		}
	}
}

func TestSandboxTLSDenyOnEstablishedHTTPS(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	f.useTrustedE2BOrigin(t)
	caller := f.caller(t, "sandbox-tls-deny-update", true)
	const inspect = `{"name":"inspect","match":[{"domains":["*"],"schemes":["https"]}],"actions":{"bypass":true}}`
	f.rules(t, caller, "["+inspect+"]")
	f.check(t, caller, caller.id, "/before-tls-deny", true, http.StatusOK, "Hostname=")

	dial := func(ctx context.Context) (net.Conn, error) {
		headers := http.Header{"X-Agentio-Sandbox-Id": {caller.id}}
		tunnel, status, err := hbone.Dial(ctx, f.gateway, net.JoinHostPort(f.serverIP, "443"), caller.tls, headers)
		if err == nil && status != http.StatusOK {
			return nil, fmt.Errorf("HBONE CONNECT returned %d", status)
		}
		return tunnel, err
	}
	tlsConfig := &tls.Config{ServerName: f.serverName, RootCAs: f.mitmRoots, NextProtos: []string{"http/1.1"}}
	tunnel, err := dial(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close() //nolint:errcheck // The gateway can close the tunnel.
	conn := tls.Client(tunnel, tlsConfig)
	handshakeCtx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	err = conn.HandshakeContext(handshakeCtx)
	cancel()
	if err != nil {
		t.Fatalf("establish terminated TLS: %v", err)
	}
	reader := bufio.NewReader(conn)
	checkStatus := func(path string, want int) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+f.serverName+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close() //nolint:errcheck // The read below reports response errors.
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s on established TLS: HTTP %d, want %d, body %q", path, resp.StatusCode, want, body)
		}
	}
	checkStatus("/before-tls-deny", http.StatusOK)

	f.rules(t, caller, fmt.Sprintf(`[
  {"name":"deny","match":[{"domains":[%q],"ports":[443]}],"actions":{"tls":{"action":"Deny"}}},
  %s,
  {"name":"revision","match":[{"domains":[%q],"schemes":["http"]}],
   "actions":{"block":{"statusCode":409,"body":"tls-deny-loaded"}}}
]`, f.serverName, inspect, f.serverName))
	// A separate cleartext request observes the same profile revision in EPE.
	f.check(t, caller, caller.id, "/policy-revision", false, http.StatusConflict, "tls-deny-loaded")
	checkStatus("/after-tls-deny", http.StatusForbidden)

	harness.RetryAssertion(t, 90*time.Second, time.Second, func() error {
		ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		defer cancel()
		fresh, err := dial(ctx)
		if err != nil {
			return err
		}
		defer fresh.Close() //nolint:errcheck // TLS rejection can close the tunnel.
		err = tls.Client(fresh, tlsConfig).HandshakeContext(ctx)
		if err == nil {
			return errors.New("new TLS handshake succeeded after Deny")
		}
		if !sandboxTLSRejected(err) {
			return fmt.Errorf("new TLS handshake failed for an unexpected reason: %w", err)
		}
		return nil
	})
}

func TestSandboxInlinePolicyLifecycle(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	caller := f.caller(t, "sandbox-lifecycle", true)
	check := func(marker string, status int) {
		t.Helper()
		for _, id := range []string{caller.id, ""} {
			f.check(t, caller, id, "/sandbox-block", false, status, marker)
		}
	}
	check("Hostname=", http.StatusOK)
	f.rules(t, caller, sandboxHTTPRules("sandbox-v1", 451))
	check("sandbox-v1", 451)
	f.rules(t, caller, `- name: block
  match:
    - domains: ["*"]
      paths: [{type: Exact, value: /sandbox-block}]
  actions:
    block: {statusCode: 452, body: sandbox-v2}
`)
	check("sandbox-v2", 452)
	// Wait for Agentiod to reject the update before checking the last published rules.
	f.rules(t, caller, `[{`)
	f.wantCompileFailure(t, caller, true)
	check("sandbox-v2", 452)
	f.rules(t, caller, sandboxHTTPRules("sandbox-restored", 451))
	f.wantCompileFailure(t, caller, false)
	check("sandbox-restored", 451)
	f.rules(t, caller, `[]`)
	check("Hostname=", http.StatusOK)
	f.rules(t, caller, sandboxHTTPRules("sandbox-after-clear", 451))
	check("sandbox-after-clear", 451)
	f.rules(t, caller, "")
	check("Hostname=", http.StatusOK)
	f.rules(t, caller, sandboxHTTPRules("sandbox-readded", 453))
	check("sandbox-readded", 453)
}

func TestSandboxE2BNetwork(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	f.useTrustedE2BOrigin(t)
	caller := f.caller(t, "sandbox-e2b", true)
	host := f.serverName
	const path = "/sandbox-e2b"
	origin := f.check(t, caller, caller.id, path, true, http.StatusOK, "Hostname=")
	const httpRules = `"rules": [{
    "name":"native-block",
    "match":[{"domains":["*"],"schemes":["http"],"paths":[{"type":"Exact","value":"/sandbox-block"}]}],
    "actions":{"block":{"statusCode":451,"body":"native-block"}}
  }]`
	const native = `{` + httpRules + `,"tcpRules":[{"name":"native-deny-http","match":[{"ports":[80]}],"action":"Deny"}]
}`
	apply := func(t *testing.T, profile, network string) {
		t.Helper()
		f.annotations(t, caller, map[string]any{
			"agents.kruise.io/security-profile": profile,
			"agents.kruise.io/e2b-network":      `{"allowInternetAccess":false,"network":{` + network + `}}`,
		})
	}
	verifyMITM := func(t *testing.T, reply sandboxReply) {
		t.Helper()
		if _, err := reply.peer.Verify(x509.VerifyOptions{Roots: f.mitmRoots, DNSName: host}); err != nil {
			t.Fatalf("terminated TLS certificate: %v", err)
		}
	}
	transform := fmt.Sprintf(`"rules":{%q:[{"transform":{"headers":{"X-Sandbox-Policy":"e2b-https"}}}]}`, host)
	allowDomain := fmt.Sprintf(`"allowOut":[%q]`, host)

	if !t.Run("transform alone does not grant access", func(t *testing.T) {
		apply(t, native, `"allowOut":["other.invalid"],`+transform)
		reply := f.check(t, caller, caller.id, path, true, http.StatusForbidden, "")
		verifyMITM(t, reply)
	}) {
		return
	}
	if !t.Run("domain allow without a transform passes TLS through", func(t *testing.T) {
		apply(t, native, allowDomain)
		reply := f.check(t, caller, caller.id, path, true, http.StatusOK, "Hostname=")
		if !bytes.Equal(reply.peer.Raw, origin.peer.Raw) {
			t.Fatal("E2B TLS passthrough replaced the origin certificate")
		}
		f.check(t, caller, caller.id, path, false, http.StatusOK, "Hostname=")
		f.check(t, caller, caller.id, "/sandbox-block", false, http.StatusUnavailableForLegalReasons, "native-block")
	}) {
		return
	}
	if !t.Run("domain allow with a transform terminates TLS and forwards the request", func(t *testing.T) {
		apply(t, native, allowDomain+","+transform)
		for _, id := range []string{caller.id, ""} {
			reply := f.check(t, caller, id, path, true, http.StatusOK, "RequestHeader=X-Sandbox-Policy:e2b-https")
			verifyMITM(t, reply)
		}
	}) {
		return
	}
	if !t.Run("YAML native and E2B policies", func(t *testing.T) {
		f.annotations(t, caller, map[string]any{
			"agents.kruise.io/security-profile": `rules:
  - name: native-block
    match:
      - domains: ["*"]
        schemes: [http]
        paths: [{type: Exact, value: /sandbox-block}]
    actions:
      block: {statusCode: 451, body: yaml-block}
`,
			"agents.kruise.io/e2b-network": fmt.Sprintf(`allowInternetAccess: false
network:
  allowOut: [%[1]q]
  rules:
    %[1]q:
      - transform:
          headers: {X-Sandbox-Policy: yaml-e2b}
`, host),
		})
		f.check(t, caller, caller.id, "/sandbox-block", false, http.StatusUnavailableForLegalReasons, "yaml-block")
		reply := f.check(t, caller, caller.id, path, true, http.StatusOK, "RequestHeader=X-Sandbox-Policy:yaml-e2b")
		verifyMITM(t, reply)
	}) {
		return
	}
	t.Run("native TCP denial precedes E2B CIDR allow", func(t *testing.T) {
		const addresses = `"allowOut":["0.0.0.0/0","::/0"]`
		apply(t, native, addresses)
		f.check(t, caller, caller.id, path, false, http.StatusForbidden, "")
		apply(t, "{"+httpRules+"}", addresses)
		f.check(t, caller, caller.id, path, false, http.StatusOK, "Hostname=")
	})
}

func TestSandboxIdentitySelection(t *testing.T) {
	f := newSandboxPolicyFixture(t)
	a := f.caller(t, "sandbox-a", true)
	b := f.caller(t, "sandbox-b", true)
	ordinary := f.caller(t, "sandbox-ordinary", false)
	f.rules(t, a, sandboxHTTPRules("sandbox-a-policy", 451))
	f.rules(t, b, sandboxHTTPRules("sandbox-b-policy", 452))
	for range 3 {
		// Alternate callers and selection modes through the same gateway.
		f.check(t, a, a.id, "/sandbox-block", false, 451, "sandbox-a-policy")
		f.check(t, b, "", "/sandbox-block", false, 452, "sandbox-b-policy")
		f.check(t, a, "", "/sandbox-block", false, 451, "sandbox-a-policy")
		f.check(t, b, b.id, "/sandbox-block", false, 452, "sandbox-b-policy")
	}
	denied := func(caller sandboxCaller, id string) {
		t.Helper()
		harness.RetryAssertion(t, time.Minute, time.Second, func() error {
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			reply, err := f.request(ctx, caller, id, "/sandbox-block", "80", false)
			if err != nil {
				return err
			}
			if reply.connect != http.StatusForbidden {
				return fmt.Errorf("CONNECT=%d, want identity rejection 403", reply.connect)
			}
			return nil
		})
	}
	// A valid name fallback must not rescue an explicit missing or wrong identity.
	denied(a, "kruise:missing")
	denied(a, b.id)
	denied(b, a.id)
	f.check(t, ordinary, "", "/sandbox-block", false, http.StatusOK, "Hostname=")
	for _, binding := range []string{string(b.pod.UID), ""} {
		f.bind(t, a, binding)
		for _, id := range []string{a.id, ""} {
			denied(a, id)
		}
	}
	f.bind(t, a, string(a.pod.UID))
	for _, id := range []string{a.id, ""} {
		f.check(t, a, id, "/sandbox-block", false, 451, "sandbox-a-policy")
	}
}

func applySandboxPolicyConfig(t *testing.T, scope *kube.ResourceScope, host, upstreamCA string) {
	t.Helper()
	rig.ApplyConfig(
		t,
		scope,
		map[string]any{"Namespace": resolvedAgentioConfig.Namespace, "Host": host, "UpstreamCA": upstreamCA},
		`
apiVersion: v1
kind: ConfigMap
metadata:
  name: `+harness.ConfigMapName+`
data:
  config: |
    egressPolicies:
    - gateway:
        service: egress-gateway.{{ .Namespace }}.svc.cluster.local
      policy: GATEWAY
    egressGateways:
    - name: egress-gateway
      namespace: {{ .Namespace }}
      {{ if .UpstreamCA }}
      upstreamTrustBundle:
        additionalSources:
        - configMapRef: {name: {{ .UpstreamCA }}, key: ca.crt}
      {{ end }}
      tlsTermination:
        includeHosts: [{{ .Host | printf "%q" }}]
`,
	)
}
