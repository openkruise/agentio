// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package upstreamproxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestGatewayOriginFormCannotChangePinnedAuthority(t *testing.T) {
	for _, path := range []string{"/v1?", "//other.invalid/path", "/a%2Fb?x=%2F"} {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "target.invalid:80" || r.RequestURI != "http://target.invalid:80"+path {
				t.Errorf("authorized origin form changed: host=%q uri=%q", r.Host, r.RequestURI)
			}
			w.WriteHeader(http.StatusOK)
		}))
		gateway, err := NewGateway(nil)
		if err != nil {
			t.Fatal(err)
		}
		outlet := RuleOutlet{ProfileUID: "profile", PolicyVersion: Version([]byte("policy")), ProxyURL: proxy.URL}
		if err := gateway.Install([]RuleOutlet{outlet}); err != nil {
			t.Fatal(err)
		}
		binding := Binding{
			WorkloadUID: "workload",
			Scheme:      "http",
			Authority:   "target.invalid:80",
			Method:      "GET",
			Path:        path,
		}
		permit, err := gateway.Prepare(
			Decision{
				Protocol:      1,
				Binding:       binding,
				ProfileUID:    outlet.ProfileUID,
				PolicyVersion: outlet.PolicyVersion,
				ProxyURL:      outlet.ProxyURL,
				ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
			},
			binding,
		)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodGet, "http://target.invalid:80"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := gateway.Forward(request, permit)
		if err != nil {
			t.Fatal(err)
		}
		closeProxyTestResource(t, response.Body)
		gateway.Close()
		proxy.Close()
	}
}

func TestGatewayRequiresBoundReadySingleUsePermit(t *testing.T) {
	var calls atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.RequestURI != "http://target.invalid:80/v1?q=1" || r.Host != "target.invalid:80" {
			t.Errorf("target changed: %s %s", r.RequestURI, r.Host)
		}
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credential leaked")
		}
		if _, err := io.WriteString(w, "proxied"); err != nil {
			t.Error(err)
		}
	}))
	defer proxy.Close()
	g, err := NewGateway(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	version := Version([]byte("accepted policy"))
	entry := RuleOutlet{ProfileUID: "uid", PolicyVersion: version, Rule: 3, ProxyURL: proxy.URL}
	binding := Binding{
		WorkloadUID: "workload",
		Scheme:      "http",
		Authority:   "target.invalid:80",
		Method:      "GET",
		Path:        "/v1?q=1",
	}
	decision := Decision{
		Protocol:      1,
		Binding:       binding,
		ProfileUID:    "uid",
		PolicyVersion: version,
		Rule:          3,
		ProxyURL:      proxy.URL,
		ProxyAddress:  netip.MustParseAddrPort(proxy.Listener.Addr().String()),
	}
	if _, err := g.Prepare(decision, binding); err == nil {
		t.Fatal("unready outlet accepted")
	}
	if err := g.Install([]RuleOutlet{entry}); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Decision){
		func(d *Decision) { d.Binding.WorkloadUID = "attacker" },
		func(d *Decision) { d.Binding.Authority = "other.invalid" },
		func(d *Decision) { d.PolicyVersion = Version([]byte("stale")) },
		func(d *Decision) { d.ProxyURL = "http://127.0.0.1:1" },
		func(d *Decision) { d.ProxyAddress = netip.AddrPort{} },
		func(d *Decision) {
			d.ProxyAddress = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.99"), d.ProxyAddress.Port())
		},
		func(d *Decision) { d.ProxyAddress = netip.AddrPortFrom(d.ProxyAddress.Addr(), 0) },
		func(d *Decision) { d.ProxyAddress = netip.AddrPortFrom(d.ProxyAddress.Addr(), 1) },
		func(d *Decision) { d.Rule++ },
		func(d *Decision) { d.Protocol = 0 },
	} {
		bad := decision
		mutate(&bad)
		if _, err := g.Prepare(bad, binding); err == nil {
			t.Fatalf("invalid decision accepted: %+v", bad)
		}
	}
	permit, err := g.Prepare(decision, binding)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("Prepare established an upstream connection")
	}
	copiedPermit := *permit
	req, err := http.NewRequest("GET", "http://target.invalid:80/v1?q=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Proxy-Authorization", "Basic forbidden")
	req.Header.Set("x-agentio-proxy", "http://127.0.0.1:1")
	if _, err := g.Forward(req, nil); err == nil {
		t.Fatal("business header replaced permit")
	}
	changed := req.Clone(t.Context())
	changed.URL.Host = "attacker.invalid"
	if _, err := g.Forward(changed, permit); err == nil {
		t.Fatal("target mutation accepted")
	}
	resp, err := g.Forward(req, permit)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	closeProxyTestResource(t, resp.Body)
	if err != nil || string(body) != "proxied" {
		t.Fatalf("body=%q error=%v", body, err)
	}
	if _, err := g.Forward(req, permit); err == nil {
		t.Fatal("permit replay accepted")
	}
	if _, err := g.Forward(req, &copiedPermit); err == nil {
		t.Fatal("copied permit bypassed single use")
	}
	if calls.Load() != 1 {
		t.Fatalf("unexpected proxy connections: %d", calls.Load())
	}
	stale, err := g.Prepare(decision, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Install(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Forward(req, stale); err == nil {
		t.Fatal("retired permit accepted")
	}
	if calls.Load() != 1 {
		t.Fatal("retired permit established a connection")
	}
}

func TestGatewayInvalidUpdateRetainsSnapshot(t *testing.T) {
	g, err := NewGateway(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	entry := RuleOutlet{
		ProfileUID:    "uid",
		PolicyVersion: Version([]byte("policy")),
		ProxyURL:      "http://proxy.example:80",
	}
	if err := g.Install([]RuleOutlet{entry}); err != nil {
		t.Fatal(err)
	}
	bad := entry
	bad.ProxyURL = "direct"
	if err := g.Install([]RuleOutlet{bad}); err == nil {
		t.Fatal("bad update accepted")
	}
	b := Binding{WorkloadUID: "w", Scheme: "https", Authority: "target.example", Method: "GET", Path: "/"}
	if _, err := g.Prepare(
		Decision{
			Protocol:      1,
			Binding:       b,
			ProfileUID:    "uid",
			PolicyVersion: entry.PolicyVersion,
			ProxyURL:      entry.ProxyURL,
			ProxyAddress:  netip.MustParseAddrPort("192.0.2.20:80"),
		},
		b,
	); err != nil {
		t.Fatalf("last known good snapshot lost: %v", err)
	}
}

func TestGatewayDialsAuthorizedProxyAddressAndKeepsTLSName(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "example.com" || r.RequestURI != "http://origin.invalid:80/" {
			t.Errorf("wrong proxy TLS name or origin URL: %q, %q", r.TLS.ServerName, r.RequestURI)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	g, err := NewGateway(proxy.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	address := netip.MustParseAddrPort(proxy.Listener.Addr().String())
	endpoint := "https://" + net.JoinHostPort("example.com", strconv.Itoa(int(address.Port())))
	outlet := RuleOutlet{ProfileUID: "profile", PolicyVersion: Version([]byte("policy")), ProxyURL: endpoint}
	if err := g.Install([]RuleOutlet{outlet}); err != nil {
		t.Fatal(err)
	}
	binding := Binding{
		WorkloadUID: "workload",
		Scheme:      "http",
		Authority:   "origin.invalid:80",
		Method:      "GET",
		Path:        "/",
	}
	decision := Decision{
		Protocol:      1,
		Binding:       binding,
		ProfileUID:    outlet.ProfileUID,
		PolicyVersion: outlet.PolicyVersion,
		ProxyURL:      endpoint,
		ProxyAddress:  address,
	}
	permit, err := g.Prepare(decision, binding)
	if err != nil {
		t.Fatal(err)
	}
	// A later grant for another address cannot change where this one dials.
	decision.ProxyAddress = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.20"), address.Port())
	replacement, err := g.Prepare(decision, binding)
	if err != nil || replacement.transport == permit.transport {
		t.Fatalf("address change did not replace the transport: %v", err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.invalid:80/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := g.Forward(request, permit)
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxyTestResource(t, response.Body)
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected proxy response: %d", response.StatusCode)
	}
}
