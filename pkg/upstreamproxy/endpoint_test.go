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

import "testing"

func TestParse(t *testing.T) {
	for _, raw := range []string{"direct", "default", "http://p", "http://p:0", "http://p:65536", "http://u:p@p:80", "http://p:80/x", "http://p:80?", "http://p:80?q=x", "http://p:80#", "http://p:80#x", "socks5://p:1080", "SOCKS5://p:1080", "socks5h://p:80", "http://[fe80::1%25en0]:80", "http://p:80/%2f"} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"http://PROXY.Example.:80/", "https://127.0.0.1:443", "https://[::1]:443"} {
		if _, err := Parse(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	u, err := Parse("http://PROXY.Example.:80/")
	if err != nil || u != (Endpoint{Host: "proxy.example", Port: 80}) {
		t.Fatalf("normalization: %v %v", u, err)
	}
}

func TestParseCanonicalIPv6(t *testing.T) {
	for raw, want := range map[string]string{
		"https://[2001:0DB8::1]:443":    "2001:db8::1",
		"https://[::ffff:c000:201]:443": "::ffff:192.0.2.1",
	} {
		u, err := Parse(raw)
		if err != nil || u != (Endpoint{Host: want, Port: 443, RequireTLS: true}) {
			t.Errorf("Parse(%q) = %v, %v; want %s", raw, u, err, want)
		}
	}
}

func TestParseErrorOmitsProxyCredentials(t *testing.T) {
	for name, raw := range map[string]string{
		"invalid port":   "http://proxy-user:proxy-password@proxy.example:bad",
		"invalid escape": "http://proxy-user:proxy-password@proxy.example:80/%zz",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(raw)
			if err == nil || err.Error() != "invalid proxy URL" {
				t.Fatal("expected a sanitized proxy URL parse error")
			}
		})
	}
}
