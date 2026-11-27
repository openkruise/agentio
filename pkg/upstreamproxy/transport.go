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

// Package upstreamproxy implements the protocol leg for an already authorized
// normal HTTP request. It is not a policy authorizer or an Envoy integration.
package upstreamproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Parse validates the unauthenticated proxy endpoint. An explicit port is required.
func Parse(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, fmt.Errorf("proxy URL exceeds 2048 bytes")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// The parser error can include credentials from the original URL.
		return nil, fmt.Errorf("invalid proxy URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q: only http and https are supported", u.Scheme)
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.Contains(raw, "#") ||
		(u.Path != "" && u.Path != "/") ||
		u.RawPath != "" {
		return nil, fmt.Errorf("proxy URL cannot contain userinfo, path, query or fragment")
	}
	host, err := canonicalProxyEndpoint(u.Host)
	if err != nil {
		return nil, err
	}
	u.Host = host
	u.Path = ""
	return u, nil
}

func canonicalProxyEndpoint(authority string) (string, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || strings.ContainsAny(host, "% /\\") {
		return "", fmt.Errorf("proxy requires a host and explicit port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid proxy port")
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("invalid proxy port")
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", fmt.Errorf("proxy host is empty")
	}
	if strings.Contains(host, ":") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", fmt.Errorf("invalid proxy IPv6 address")
		}
	} else if err := validateProxyDNSName(host); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), nil
}

func validateProxyDNSName(host string) error {
	if len(host) > 253 {
		return fmt.Errorf("proxy host is too long")
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid proxy DNS name")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("invalid proxy DNS name")
			}
		}
	}
	return nil
}

// Transport owns pools for exactly one proxy. Construct a separate instance
// for each endpoint/version; CloseIdleConnections retires its idle pools.
// Callers must authorize the real target before invoking RoundTrip.
type Transport struct {
	transport *http.Transport
}

func newTransport(u *url.URL, trust *tls.Config, address netip.AddrPort) (*Transport, error) {
	if !address.IsValid() || address.Port() == 0 {
		return nil, fmt.Errorf("proxy transport requires a pinned dial address")
	}
	if trust != nil && trust.InsecureSkipVerify {
		return nil, fmt.Errorf("proxy TLS verification cannot be disabled")
	}
	if trust != nil && (len(trust.Certificates) != 0 || trust.GetClientCertificate != nil) {
		return nil, fmt.Errorf("proxy client certificate authentication is unsupported")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy:                 http.ProxyURL(u),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	t.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address.String())
	}
	if trust != nil {
		t.TLSClientConfig = trust.Clone()
	}
	return &Transport{transport: t}, nil
}

// CloseIdleConnections closes the idle connections in the proxy pool.
func (t *Transport) CloseIdleConnections() { t.transport.CloseIdleConnections() }

// RoundTrip forwards an authorized request through the configured proxy.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") || req.URL.Host == "" ||
		req.URL.User != nil ||
		strings.EqualFold(req.Method, "CONNECT") ||
		req.RequestURI != "" {
		return nil, fmt.Errorf("proxy transport requires a normal authorized HTTP(S) request")
	}
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return nil, fmt.Errorf("authorized URL and HTTP authority disagree")
	}
	// A certificate name override would also override the target name within
	// CONNECT. Both TLS layers must derive identity from their own URLs.
	if c := t.transport.TLSClientConfig; c != nil && c.ServerName != "" {
		return nil, fmt.Errorf("fixed TLS server name is unsupported")
	}
	// The body reader may populate trailers at EOF, so retain its trailer map.
	clone := req.WithContext(req.Context())
	clone.Header = req.Header.Clone()
	for name := range clone.Header {
		if strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "Proxy-Connection") {
			delete(clone.Header, name)
		}
	}
	resp, err := t.transport.RoundTrip(clone)
	if err == nil && req.URL.Scheme == "http" && resp.StatusCode == http.StatusProxyAuthRequired {
		_ = resp.Body.Close() //nolint:errcheck // Discard the rejected response and report the authentication error.
		return nil, fmt.Errorf("upstream proxy authentication is unsupported")
	}
	return resp, err
}
