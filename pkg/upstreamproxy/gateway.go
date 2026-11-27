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

package upstreamproxy

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Version binds a decision to the exact policy JSON received from the control plane.
func Version(policyJSON []byte) string {
	hash := sha256.Sum256(policyJSON)
	return hex.EncodeToString(hash[:])
}

// Binding is captured from authenticated stream state before policy execution.
// The consumer must not construct it from application routing headers after evaluation.
type Binding struct {
	WorkloadUID string `json:"workloadUID"`
	Scheme      string `json:"scheme"`
	Authority   string `json:"authority"`
	Method      string `json:"method"`
	Path        string `json:"path"`
}

// Decision is an internal, finalized EPE verdict, not a public policy API.
// Only the trusted primary ext_proc response may supply this value. Validation
// against a locally installed policy snapshot does not authenticate its sender.
type Decision struct {
	Protocol      int            `json:"protocol"`
	Binding       Binding        `json:"binding"`
	ProfileUID    string         `json:"profileUID"`
	PolicyVersion string         `json:"policyVersion"`
	Rule          int            `json:"rule"`
	ProxyURL      string         `json:"proxyURL"`
	ProxyAddress  netip.AddrPort `json:"proxyAddress"`
}

// RuleOutlet is installed from trusted control-plane data, never from a verdict.
type RuleOutlet struct {
	ProfileUID    string `json:"profileUID"`
	PolicyVersion string `json:"policyVersion"`
	Rule          int    `json:"rule"`
	ProxyURL      string `json:"proxyURL"`
}

type outletKey struct {
	uid     string
	version string
	rule    int
}
type pool struct {
	endpoint  *url.URL
	address   netip.AddrPort
	transport *Transport
}

// Gateway is the gateway-side decision consumer and forwarding core. It exposes
// no network listener: the Envoy adapter must authenticate its own private ingress.
// Install must precede accepting decisions from the corresponding policy version.
type Gateway struct {
	mu      sync.Mutex
	trust   *tls.Config
	outlets map[outletKey]*pool
}

// NewGateway creates a forwarding core with the supplied TLS trust settings.
func NewGateway(trust *tls.Config) (*Gateway, error) {
	if trust != nil &&
		(trust.InsecureSkipVerify || trust.ServerName != "" || len(trust.Certificates) != 0 || trust.GetClientCertificate != nil) {
		return nil, fmt.Errorf("invalid gateway TLS identity settings")
	}
	g := &Gateway{outlets: map[outletKey]*pool{}}
	if trust != nil {
		g.trust = trust.Clone()
	}
	return g, nil
}

// Install atomically replaces the accepted policy versions and drains retired
// idle pools. Already in-flight requests may finish; old permits cannot start.
// A malformed replacement leaves the last known good snapshot installed.
func (g *Gateway) Install(outlets []RuleOutlet) error {
	next := make(map[outletKey]*pool, len(outlets))
	for _, entry := range outlets {
		if entry.ProfileUID == "" || len(entry.PolicyVersion) != 64 || entry.Rule < 0 {
			return fmt.Errorf("invalid outlet identity")
		}
		if _, err := hex.DecodeString(entry.PolicyVersion); err != nil {
			return fmt.Errorf("invalid policy digest: %w", err)
		}
		u, err := Parse(entry.ProxyURL)
		if err != nil {
			return err
		}
		key := outletKey{entry.ProfileUID, entry.PolicyVersion, entry.Rule}
		if _, exists := next[key]; exists {
			return fmt.Errorf("duplicate outlet rule")
		}
		next[key] = &pool{endpoint: u}
	}
	g.replaceOutlets(next)
	return nil
}

func (g *Gateway) replaceOutlets(next map[outletKey]*pool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, p := range next {
		if prior := g.outlets[key]; prior != nil && prior.endpoint.String() == p.endpoint.String() {
			next[key] = prior
		}
	}
	for key, p := range g.outlets {
		if next[key] != p && p.transport != nil {
			p.transport.CloseIdleConnections()
		}
	}
	g.outlets = next
}

// Permit is a single-use local capability. Its fields cannot be filled by
// JSON decoding or by copying an application Header into a struct.
type Permit struct {
	owner     *Gateway
	key       outletKey
	pool      *pool
	transport *Transport
	binding   Binding
	used      *atomic.Bool
}

// Prepare verifies a FINAL verdict against trusted stream identity and an
// installed outlet. Call only after all header/body checks have allowed; this
// function cannot establish connections. Missing, stale and mismatched data fail closed.
func (g *Gateway) Prepare(decision Decision, original Binding) (*Permit, error) {
	if decision.Protocol != 1 || original.WorkloadUID == "" || decision.Binding != original {
		return nil, fmt.Errorf("proxy decision binding mismatch")
	}
	if err := original.validate(); err != nil {
		return nil, err
	}
	key := outletKey{decision.ProfileUID, decision.PolicyVersion, decision.Rule}
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.outlets[key]
	if p == nil || decision.ProxyURL != p.endpoint.String() {
		return nil, fmt.Errorf("proxy decision outlet is not ready")
	}
	address := decision.ProxyAddress
	if !address.IsValid() || address.Addr().Zone() != "" || address.Port() == 0 ||
		strconv.Itoa(int(address.Port())) != p.endpoint.Port() {
		return nil, fmt.Errorf("invalid authorized proxy address")
	}
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	if literal, err := netip.ParseAddr(p.endpoint.Hostname()); err == nil && literal.Unmap() != address.Addr() {
		return nil, fmt.Errorf("proxy address does not match configured IP")
	}
	transport := p.transport
	if transport == nil || p.address != address {
		var err error
		transport, err = newTransport(p.endpoint, g.trust, address)
		if err != nil {
			return nil, err
		}
		if p.transport != nil {
			p.transport.CloseIdleConnections()
		}
		p.address, p.transport = address, transport
	}
	return &Permit{owner: g, key: key, pool: p, transport: transport, binding: original, used: &atomic.Bool{}}, nil
}

func (b Binding) validate() error {
	if b.Scheme != "http" && b.Scheme != "https" {
		return fmt.Errorf("unsupported target scheme")
	}
	if b.Method == "" || strings.EqualFold(b.Method, "CONNECT") || b.Authority == "" ||
		!strings.HasPrefix(b.Path, "/") {
		return fmt.Errorf("unsupported target request")
	}
	u, err := url.Parse(b.Scheme + "://" + b.Authority + b.Path)
	if err != nil || u.Host != b.Authority || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return fmt.Errorf("invalid authorized target")
	}
	return nil
}

// Forward consumes a locally minted permit. There is no direct fallback and
// no proxy endpoint may be learned from a request Header or a failed verdict.
func (g *Gateway) Forward(req *http.Request, permit *Permit) (*http.Response, error) {
	if permit == nil || permit.owner != g || req == nil || req.URL == nil {
		return nil, fmt.Errorf("missing proxy permit")
	}
	b := permit.binding
	if req.Method != b.Method || req.URL.Scheme != b.Scheme || req.URL.Host != b.Authority ||
		req.URL.RequestURI() != b.Path ||
		(req.Host != "" && req.Host != b.Authority) ||
		req.RequestURI != "" {
		return nil, fmt.Errorf("authorized target changed")
	}
	if !permit.used.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("proxy permit already used")
	}
	g.mu.Lock()
	current := g.outlets[permit.key] == permit.pool
	g.mu.Unlock()
	if !current {
		return nil, fmt.Errorf("proxy permit retired")
	}
	return permit.transport.RoundTrip(req)
}

// Close retires the installed outlets and their idle connections.
func (g *Gateway) Close() {
	g.replaceOutlets(nil)
}
