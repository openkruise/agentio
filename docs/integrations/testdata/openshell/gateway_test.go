// SPDX-License-Identifier: Apache-2.0

// Run explicitly via verify.sh. No changes to the AgentIO deployment.
package openshell_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"istio.io/istio/pkg/test"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
	"github.com/openkruise/agentio/extensions/epe/pkg/testing/securityprofile"
	"github.com/openkruise/agentio/pkg/features"
)

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

// Podman Machine forwards host.containers.internal to the Mac loopback.
// Native Linux can share loopback and bind the listener there directly.
func startEnvoy(t *testing.T, dir string, processor, origin net.Addr) string {
	t.Helper()
	args := []string{"run", "--detach", "--cap-drop=all", "--security-opt=no-new-privileges", "--user=65534:65534",
		"-v", dir + ":/lab:ro", "--entrypoint", "/usr/local/bin/envoy"}
	listen, port, host := "0.0.0.0", "8443", "host.containers.internal"
	address := ""
	if runtime.GOOS == "linux" {
		l := loopback(t)
		address = l.Addr().String()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		var err error
		listen, port, err = net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		host = listen
		args = append(args, "--network=host")
	} else {
		args = append(args, "--publish", "127.0.0.1::8443")
	}
	config := strings.NewReplacer(
		"LISTEN_ADDRESS", listen, "LISTEN_PORT", port, "HOST_ADDRESS", host,
		"PROCESSOR_PORT", fmt.Sprint(processor.(*net.TCPAddr).Port),
		"ORIGIN_PORT", fmt.Sprint(origin.(*net.TCPAddr).Port),
	).Replace(read(t, "envoy.yaml.tmpl"))
	if err := os.WriteFile(filepath.Join(dir, "envoy.yaml"), []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	args = append(
		args,
		os.Getenv("ENVOY_IMAGE"),
		"-c",
		"/lab/envoy.yaml",
		"--concurrency",
		"1",
		"--log-level",
		"warning",
	)
	var stderr bytes.Buffer
	cmd := exec.Command("podman", args...)
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("start Envoy: %v: %s", err, stderr.String())
	}
	id := strings.TrimSpace(string(output))
	t.Cleanup(func() {
		if t.Failed() {
			logs, err := exec.Command("podman", "logs", id).CombinedOutput()
			if err != nil {
				t.Logf("reading Envoy logs: %v", err)
			}
			t.Logf("Envoy logs: %s", logs)
		}
		for _, cmd := range [][]string{{"stop", "--time", "1", id}, {"rm", id}} {
			if out, err := exec.Command("podman", cmd...).CombinedOutput(); err != nil {
				t.Errorf("podman %s: %v %s", cmd[0], err, out)
			}
		}
	})
	if address == "" {
		out, err := exec.Command("podman", "port", id, "8443/tcp").CombinedOutput()
		if err != nil {
			t.Fatalf("podman port: %v: %s", err, out)
		}
		address = strings.TrimSpace(string(out))
	}
	return address
}

func TestEnvoyOpenShell(t *testing.T) {
	test.SetForTest(t, &features.SandboxMode, true)
	target, err := url.Parse(os.Getenv("AGENTIO_TEST_OPENSHELL"))
	if err != nil || target.Scheme != "http" || target.Hostname() != "127.0.0.1" || target.Path != "/callout" {
		t.Fatal("run verify.sh with a local OpenShell checkout")
	}
	// Count every real invocation independently of the final HTTP response.
	var calls, hits atomic.Int32
	var unavailable atomic.Bool
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL = target }}
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(endpoint.Close)
	providers := &extensionprovider.Registry{}
	t.Cleanup(providers.Close)
	if err := providers.Apply(&configv1.AgentioConfig{ExtensionProviders: []*configv1.ExtensionProvider{{
		Name: "openshell-rest", Provider: &configv1.ExtensionProvider_HttpCallout{
			HttpCallout: &configv1.HTTPCalloutProvider{Url: endpoint.URL, Timeout: "3s"},
		},
	}}}, nil); err != nil {
		t.Fatal(err)
	}
	h := securityprofile.New(t, securityprofile.Options{Providers: providers})
	ln := loopback(t)
	server := grpc.NewServer()
	extproc.RegisterExternalProcessorServer(server, h.Server)
	t.Cleanup(server.Stop)
	go func() {
		if err := server.Serve(ln); err != nil {
			t.Errorf("serve EPE: %v", err)
		}
	}()

	dir := os.Getenv("ENVOY_LAB")
	crt := filepath.Join(dir, "server.pem")
	leaf, err := tls.LoadX509KeyPair(crt, filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Host != "api.example.com" || r.TLS == nil {
			t.Error("unexpected host or cleartext")
		}
		if _, err := fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI()); err != nil {
			t.Error(err)
		}
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
	origin.StartTLS()
	t.Cleanup(origin.Close)
	addr := startEnvoy(t, dir, ln.Addr(), origin.Listener.Addr())
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(read(t, crt))) {
		t.Fatal("invalid CA")
	}
	tlsConfig := &tls.Config{RootCAs: pool, ServerName: "api.example.com", MinVersion: tls.VersionTLS12}
	deadline := time.Now().Add(12 * time.Second)
	for {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, tlsConfig)
		if err == nil {
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for Envoy TLS: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	t.Cleanup(client.CloseIdleConnections)
	check := func(name, method, path string, status int, wantCalls, wantHits int32) {
		t.Helper()
		before, seen := calls.Load(), hits.Load()
		req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "api.example.com"
		req.Header.Set("X-Team", "team-b")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := res.Body.Close(); err != nil {
				t.Error(err)
			}
		}()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		got, n := calls.Load()-before, hits.Load()-seen
		t.Logf("%s: %s %s -> %d, callouts=%d, origin=%d", name, method, path, res.StatusCode, got, n)
		if res.StatusCode != status || got != wantCalls || n != wantHits ||
			(wantHits > 0 && string(body) != method+" "+path) {
			t.Fatalf("want status=%d, callouts=%d, origin=%d; body=%q", status, wantCalls, wantHits, body)
		}
	}
	const weekly = "/team-a/weekly"
	const monthly = "/team-a/monthly"
	profile := read(t, "profile.yaml")
	check("no profile", "GET", monthly, 200, 0, 1)
	h.Fixture.ApplyYAML(strings.Replace(profile, "policy: managed", "policy: other", 1))
	check("unselected", "GET", monthly, 200, 0, 1)
	unavailable.Store(true)
	check("unselected while provider down", "GET", monthly, 200, 0, 1)
	unavailable.Store(false)
	h.Fixture.ApplyYAML(profile)
	check("weekly", "GET", weekly, 200, 1, 1)
	check("monthly", "GET", monthly, 403, 1, 0)
	check("other team", "GET", "/team-b/weekly", 403, 1, 0)
	check("write", "POST", weekly, 403, 1, 0)
	check("query", "GET", weekly+"?page=1", 403, 1, 0)
	check("after denial", "GET", weekly, 200, 1, 1)
	unavailable.Store(true)
	check("provider down", "GET", weekly, 500, 1, 0)
	unavailable.Store(false)
	check("recovered", "GET", weekly, 200, 1, 1)
	h.Fixture.ApplyYAML(read(t, "native.yaml"))
	check("native block after continue", "GET", weekly, 451, 1, 0)
	server.Stop()
	check("processor down", "GET", weekly, 500, 0, 0)
}
