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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// proxyGrantPath is served on the private proxy control socket only.
// The Envoy connection-policy filter calls it before routing to proxy-forward.sock.
const proxyGrantPath = "/grant"

// These requests are accepted only on a separate 0600 Unix socket. The native
// filter supplies the immutable Porter snapshot and the independently captured
// stream binding. Application forwarding cannot reach this handler.
type proxyCommit struct {
	Decision    upstreamproxy.Decision        `json:"decision"`
	Binding     upstreamproxy.Binding         `json:"binding"`
	Outlets     []upstreamproxy.RuleOutlet    `json:"outlets"`
	TrustBundle string                        `json:"trustBundle"`
	TLS         *configv1.UpstreamTlsSettings `json:"tls"`
}

type proxySnapshot struct {
	gateway *upstreamproxy.Gateway
	used    time.Time
}

type proxyControl struct {
	forwarder        *proxyForwarder
	mu               sync.Mutex
	snapshots        map[string]proxySnapshot
	snapshotCapacity int
	closed           bool
}

func (c *proxyControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != proxyGrantPath {
		http.NotFound(w, r)
		return
	}
	var request proxyCommit
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		http.Error(w, "invalid proxy commit", http.StatusBadRequest)
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		http.Error(w, "invalid proxy commit", http.StatusBadRequest)
		return
	}
	// Include TLS policy and CA material so changes don't reuse an old pool.
	data, err := json.Marshal(struct {
		Outlets []upstreamproxy.RuleOutlet
		Trust   string
		TLS     *configv1.UpstreamTlsSettings
	}{request.Outlets, request.TrustBundle, request.TLS})
	if err != nil {
		http.Error(w, "invalid proxy snapshot", http.StatusBadRequest)
		return
	}
	key := upstreamproxy.Version(data)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		http.Error(w, "proxy control closed", http.StatusServiceUnavailable)
		return
	}
	now := time.Now()
	snapshot, found, evict := c.selectSnapshot(key, now)
	cache := found || evict != "" || len(c.snapshots) < c.snapshotCapacity
	if !found {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(request.TrustBundle)) {
			http.Error(w, "missing proxy trust bundle", http.StatusServiceUnavailable)
			return
		}
		tlsConfig, err := proxyTLSConfig(request.TLS, roots)
		if err != nil {
			http.Error(w, "invalid proxy TLS configuration", http.StatusServiceUnavailable)
			return
		}
		gateway, err := upstreamproxy.NewGateway(tlsConfig)
		if err != nil {
			http.Error(w, "invalid proxy trust configuration", http.StatusServiceUnavailable)
			return
		}
		if err := gateway.Install(request.Outlets); err != nil {
			gateway.Close()
			http.Error(w, "invalid proxy snapshot", http.StatusBadRequest)
			return
		}
		snapshot.gateway = gateway
	}
	ticket, err := c.forwarder.commit(snapshot.gateway, request.Decision, request.Binding, !cache)
	if err != nil {
		if !found {
			snapshot.gateway.Close()
		}
		http.Error(w, "proxy decision rejected", http.StatusForbidden)
		return
	}
	if evict != "" {
		c.snapshots[evict].gateway.Close()
		delete(c.snapshots, evict)
	}
	if cache {
		snapshot.used = now
		c.snapshots[key] = snapshot
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, ticket); err != nil {
		proxyForwardLog.Debug("could not send proxy grant", "error", err)
	}
}

// selectSnapshot prunes idle entries and identifies the eviction candidate, if needed.
// The caller holds c.mu and commits the eviction only after a grant is issued.
func (c *proxyControl) selectSnapshot(key string, now time.Time) (proxySnapshot, bool, string) {
	busy := c.forwarder.busyGateways(now)
	for name, snapshot := range c.snapshots {
		if _, inUse := busy[snapshot.gateway]; !inUse && now.Sub(snapshot.used) > 5*time.Minute {
			snapshot.gateway.Close()
			delete(c.snapshots, name)
		}
	}
	snapshot, found := c.snapshots[key]
	if found || len(c.snapshots) < c.snapshotCapacity {
		return snapshot, found, ""
	}
	var evict string
	for name, candidate := range c.snapshots {
		if _, inUse := busy[candidate.gateway]; !inUse &&
			(evict == "" || candidate.used.Before(c.snapshots[evict].used)) {
			evict = name
		}
	}
	return snapshot, false, evict
}

// Envoy configures TLS 1.2 cipher suites using OpenSSL names. Go uses IANA IDs.
// Keep this mapping explicit so an unsupported suite cannot silently enable defaults.
var proxyCipherSuiteIDs = map[string]uint16{
	"ECDHE-ECDSA-AES128-GCM-SHA256": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	"ECDHE-RSA-AES128-GCM-SHA256":   tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	"ECDHE-ECDSA-AES256-GCM-SHA384": tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	"ECDHE-RSA-AES256-GCM-SHA384":   tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	"ECDHE-ECDSA-CHACHA20-POLY1305": tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	"ECDHE-RSA-CHACHA20-POLY1305":   tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	"ECDHE-ECDSA-AES128-SHA":        tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	"ECDHE-RSA-AES128-SHA":          tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	"ECDHE-ECDSA-AES256-SHA":        tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	"ECDHE-RSA-AES256-SHA":          tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	"AES128-GCM-SHA256":             tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	"AES256-GCM-SHA384":             tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	"AES128-SHA":                    tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	"AES256-SHA":                    tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	"DES-CBC3-SHA":                  tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

func proxyTLSConfig(settings *configv1.UpstreamTlsSettings, roots *x509.CertPool) (*tls.Config, error) {
	if err := model.ValidateUpstreamTLS(settings); err != nil {
		return nil, err
	}
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	if settings.GetMinProtocolVersion() == configv1.UpstreamTlsSettings_TLSV1_3 {
		config.MinVersion = tls.VersionTLS13
	}
	if settings.GetMaxProtocolVersion() == configv1.UpstreamTlsSettings_TLSV1_2 {
		config.MaxVersion = tls.VersionTLS12
	}
	for _, suite := range model.UpstreamTLSCipherSuites(settings) {
		id, ok := proxyCipherSuiteIDs[suite]
		if !ok {
			return nil, fmt.Errorf("unsupported proxy cipher suite %q", suite)
		}
		config.CipherSuites = append(config.CipherSuites, id)
	}
	return config, nil
}

func (c *proxyControl) Close() {
	c.forwarder.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, snapshot := range c.snapshots {
		snapshot.gateway.Close()
	}
	clear(c.snapshots)
}

func startProxyForwarding(c Config) (func(), <-chan error, error) {
	control := &proxyControl{
		forwarder:        newProxyForwarder(),
		snapshots:        map[string]proxySnapshot{},
		snapshotCapacity: c.ProxySnapshotCacheCapacity,
	}
	done := make(chan error, 2)
	var servers []*http.Server
	closeAll := func() {
		for _, server := range servers {
			closeResource(server)
		}
		control.Close()
	}
	for _, endpoint := range []struct {
		name    string
		handler http.Handler
	}{
		{"proxy-control.sock", control}, {"proxy-forward.sock", control.forwarder},
	} {
		listener, err := listenSocket(filepath.Join(c.Proxy.ConfigPath, endpoint.name))
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("start private proxy service: %w", err)
		}
		server := &http.Server{Handler: endpoint.handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
		servers = append(servers, server)
		go func() { done <- server.Serve(listener) }()
	}
	return closeAll, done, nil
}
