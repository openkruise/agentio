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
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// CanonicalAuthority binds a wire authority to the observed destination port
// when supplied. Without it, an explicit authority port precedes the scheme default.
func CanonicalAuthority(authority, scheme string, destinationPort uint16) (string, error) {
	var port uint16
	switch scheme {
	case "http":
		port = 80
	case "https":
		port = 443
	default:
		return "", fmt.Errorf("invalid proxy target scheme")
	}
	host, suffix := authority, ""
	bracketed := strings.HasPrefix(authority, "[")
	if bracketed {
		var found bool
		host, suffix, found = strings.Cut(authority[1:], "]")
		if !found || suffix != "" && !strings.HasPrefix(suffix, ":") {
			return "", fmt.Errorf("invalid proxy target host")
		}
	} else if name, rest, found := strings.Cut(authority, ":"); found {
		host, suffix = name, ":"+rest
	}
	if suffix != "" {
		digits := suffix[1:]
		n, err := strconv.ParseUint(digits, 10, 16)
		if err != nil || n == 0 {
			return "", fmt.Errorf("invalid proxy target port")
		}
		port = uint16(n)
	}
	if destinationPort != 0 {
		port = destinationPort
	}
	host, err := canonicalProxyHost(host, bracketed)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func canonicalProxyHost(host string, bracketed bool) (string, error) {
	if !bracketed {
		host = strings.TrimSuffix(host, ".")
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" && bracketed == ip.Is6() {
		host = ip.Unmap().String()
	} else {
		if bracketed || host == "" || strings.HasSuffix(host, ".") {
			return "", fmt.Errorf("invalid proxy target host")
		}
		for i := 0; i < len(host); i++ {
			b := host[i]
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '.' || b == '_') {
				return "", fmt.Errorf("invalid proxy target host")
			}
		}
		host = strings.ToLower(host)
	}
	return host, nil
}
