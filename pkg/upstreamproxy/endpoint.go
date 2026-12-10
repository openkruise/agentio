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

// Package upstreamproxy defines the shared proxy endpoint and final-verdict
// contract used by the compiler and EPE. Envoy owns all forwarding.
package upstreamproxy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Endpoint is the canonical address and transport parsed from a proxy URL.
type Endpoint struct {
	Host       string
	Port       uint16
	RequireTLS bool
}

func (e Endpoint) String() string {
	scheme := "http"
	if e.RequireTLS {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// Parse validates the unauthenticated proxy endpoint. An explicit port is required.
func Parse(raw string) (Endpoint, error) {
	if len(raw) > 2048 {
		return Endpoint{}, fmt.Errorf("proxy URL exceeds 2048 bytes")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// The parser error can include credentials from the original URL.
		return Endpoint{}, fmt.Errorf("invalid proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Endpoint{}, fmt.Errorf("unsupported upstream proxy scheme %q: only http and https are supported", scheme)
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.Contains(raw, "#") ||
		(u.Path != "" && u.Path != "/") ||
		u.RawPath != "" {
		return Endpoint{}, fmt.Errorf("proxy URL cannot contain userinfo, path, query or fragment")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || strings.ContainsAny(host, "% /\\") {
		return Endpoint{}, fmt.Errorf("proxy requires a host and explicit port")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return Endpoint{}, fmt.Errorf("invalid proxy port")
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() {
			return Endpoint{}, fmt.Errorf("invalid proxy IPv6 address")
		}
		host = ip.String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if err := validateProxyDNSName(host); err != nil {
			return Endpoint{}, err
		}
	}
	return Endpoint{Host: host, Port: uint16(p), RequireTLS: scheme == "https"}, nil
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
