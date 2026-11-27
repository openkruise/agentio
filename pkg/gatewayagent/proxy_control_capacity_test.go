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

package gatewayagent

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestProxySnapshotCapacityAllowsUncachedForwarding(t *testing.T) {
	const capacity = 2
	started, unblock := make(chan struct{}), make(chan struct{})
	closed := false
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-started:
		default:
			close(started)
			<-unblock
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	defer func() {
		if !closed {
			close(unblock)
		}
	}()
	c := &proxyControl{
		forwarder:        newProxyForwarder(),
		snapshots:        map[string]proxySnapshot{},
		snapshotCapacity: capacity,
	}
	defer c.Close()
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	binding := upstreamproxy.Binding{
		WorkloadUID: "workload",
		Scheme:      "http",
		Authority:   "192.0.2.8:80",
		Method:      "GET",
		Path:        "/",
	}
	commit := func(index int) (string, upstreamproxy.Decision) {
		t.Helper()
		version := upstreamproxy.Version([]byte(fmt.Sprint(index)))
		outlet := upstreamproxy.RuleOutlet{ProfileUID: "profile", PolicyVersion: version, ProxyURL: proxy.URL}
		decision := upstreamproxy.Decision{
			Protocol:      1,
			Binding:       binding,
			ProfileUID:    outlet.ProfileUID,
			PolicyVersion: version,
			ProxyURL:      outlet.ProxyURL,
			ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
		}
		data, err := json.Marshal(
			proxyCommit{
				Decision:    decision,
				Binding:     binding,
				Outlets:     []upstreamproxy.RuleOutlet{outlet},
				TrustBundle: bundle,
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		c.ServeHTTP(response, httptest.NewRequest(http.MethodPost, proxyGrantPath, bytes.NewReader(data)))
		if response.Code != http.StatusOK {
			t.Fatalf("snapshot %d returned %d: %s", index, response.Code, response.Body)
		}
		return response.Body.String(), decision
	}
	tickets := make([]string, capacity)
	for i := range tickets {
		tickets[i], _ = commit(i)
	}
	forward := func(ticket string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, binding.Path, nil)
		request.Host = binding.Authority
		request.Header.Set(proxyPermitHeader, ticket)
		response := httptest.NewRecorder()
		c.forwarder.ServeHTTP(response, request)
		return response
	}
	var response *httptest.ResponseRecorder
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		response = forward(tickets[0])
	}()
	select {
	case <-started:
	case <-finished:
		t.Fatalf("grant failed before opening proxy connection: %d %s", response.Code, response.Body)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for local proxy")
	}
	uncachedTicket, decision := commit(capacity)
	c.forwarder.mu.Lock()
	uncached := c.forwarder.grants[uncachedTicket]
	c.forwarder.mu.Unlock()
	if got := len(c.snapshots); got != capacity || uncached.uncachedTimer == nil {
		t.Fatalf("overflow should be uncached, got %d cached snapshots", got)
	}
	if response := forward(uncachedTicket); response.Code != http.StatusNoContent {
		t.Fatalf("uncached grant failed: %d %s", response.Code, response.Body)
	}
	if _, err := uncached.gateway.Prepare(decision, binding); err == nil {
		t.Fatal("uncached gateway was not retired")
	}

	c.forwarder.mu.Lock()
	expired := c.forwarder.grants[tickets[1]]
	expired.expires = time.Now().Add(-time.Second)
	c.forwarder.grants[tickets[1]] = expired
	c.forwarder.mu.Unlock()
	commit(capacity)
	if len(c.snapshots) != capacity {
		t.Fatalf("cached %d snapshots, want %d", len(c.snapshots), capacity)
	}
	for _, snapshot := range c.snapshots {
		if snapshot.gateway == expired.gateway {
			t.Fatal("expired snapshot was not evicted")
		}
	}
	close(unblock)
	closed = true
	<-finished
	if response.Code != http.StatusNoContent {
		t.Fatalf("active grant failed: %d %s", response.Code, response.Body)
	}
}

func TestProxyGrantAppliesTLSVersionAndCipherSettings(t *testing.T) {
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.Version != tls.VersionTLS12 || r.TLS.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Errorf("unexpected TLS connection: %+v", r.TLS)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	proxy.TLS = &tls.Config{
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	proxy.StartTLS()
	defer proxy.Close()
	c := &proxyControl{forwarder: newProxyForwarder(), snapshots: map[string]proxySnapshot{}}
	defer c.Close()
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
	binding := upstreamproxy.Binding{
		WorkloadUID: "workload",
		Scheme:      "http",
		Authority:   "192.0.2.8:80",
		Method:      "GET",
		Path:        "/",
	}
	outlet := upstreamproxy.RuleOutlet{
		ProfileUID:    "profile",
		PolicyVersion: upstreamproxy.Version([]byte("policy")),
		ProxyURL:      proxy.URL,
	}
	decision := upstreamproxy.Decision{
		Protocol:      1,
		Binding:       binding,
		ProfileUID:    outlet.ProfileUID,
		PolicyVersion: outlet.PolicyVersion,
		ProxyURL:      outlet.ProxyURL,
		ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
	}
	for _, tc := range []struct {
		settings *configv1.UpstreamTlsSettings
		status   int
	}{
		{&configv1.UpstreamTlsSettings{CipherSuites: []string{"ECDHE-RSA-AES128-GCM-SHA256"}}, http.StatusNoContent},
		{&configv1.UpstreamTlsSettings{MinProtocolVersion: configv1.UpstreamTlsSettings_TLSV1_3}, http.StatusBadGateway},
		{&configv1.UpstreamTlsSettings{CipherSuites: []string{"ECDHE-RSA-AES256-GCM-SHA384"}}, http.StatusBadGateway},
	} {
		data, err := json.Marshal(
			proxyCommit{
				Decision:    decision,
				Binding:     binding,
				Outlets:     []upstreamproxy.RuleOutlet{outlet},
				TrustBundle: bundle,
				TLS:         tc.settings,
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		grant := httptest.NewRecorder()
		c.ServeHTTP(grant, httptest.NewRequest(http.MethodPost, proxyGrantPath, bytes.NewReader(data)))
		if grant.Code != http.StatusOK {
			t.Fatalf("grant failed: %d %s", grant.Code, grant.Body)
		}
		request := httptest.NewRequest(http.MethodGet, binding.Path, nil)
		request.Host = binding.Authority
		request.Header.Set(proxyPermitHeader, grant.Body.String())
		response := httptest.NewRecorder()
		c.forwarder.ServeHTTP(response, request)
		if response.Code != tc.status {
			t.Fatalf("TLS settings %v: got %d, want %d: %s", tc.settings, response.Code, tc.status, response.Body)
		}
	}
}
