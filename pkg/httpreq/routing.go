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

package httpreq

import (
	"net/url"
	"strconv"
	"strings"
)

// SplitHostPort extracts (host, port) from a request authority. IPv6
// authorities in bracket form (e.g. "[::1]:8080") are returned without the
// brackets and the trailing port. A non-numeric or out-of-range port is
// returned as 0 (no match for any non-empty Ports list).
func SplitHostPort(authority string) (string, int32) {
	if authority == "" {
		return "", 0
	}
	if authority[0] == '[' {
		end := strings.IndexByte(authority, ']')
		if end <= 0 {
			return authority, 0
		}
		host := authority[1:end]
		if end+1 < len(authority) && authority[end+1] == ':' {
			return host, parsePort(authority[end+2:])
		}
		return host, 0
	}
	if host, port, ok := strings.Cut(authority, ":"); ok {
		return host, parsePort(port)
	}
	return authority, 0
}

// parsePort returns the port number, or 0 when the input is empty,
// non-numeric, or out of the [1, 65535] range.
func parsePort(s string) int32 {
	if s == "" {
		return 0
	}
	v, err := strconv.Atoi(s)
	if err != nil || v <= 0 || v > 65535 {
		return 0
	}
	return int32(v)
}

// InferPortFromScheme returns the conventional default port for the scheme,
// or 0 when the scheme is empty or unrecognized.
func InferPortFromScheme(scheme string) int32 {
	switch strings.ToLower(scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

// Parse extracts an HTTPRequest from Envoy header values.
// Envoy sends pseudo-headers (:method, :path, :authority, :scheme) and the
// Host header. :authority is the gRPC/HTTP2 equivalent of Host.
//
// Splits performed here:
//   - :authority "host:port"  -> Host, Port
//   - :path "/p?q=1"          -> Path, Query
//
// Port inference: for ordinary requests whose :authority does not include an
// explicit port, the default is taken from :scheme — http=80, https=443. A
// CONNECT authority must name its target port explicitly; its :scheme belongs
// to the proxy hop and is never used to invent a tunnel target port. The
// :scheme value itself is stored on HTTPRequest.Scheme.
//
// A malformed query returns the successfully parsed pairs along with the error.
func Parse(headers Headers) (HTTPRequest, error) {
	info := HTTPRequest{
		Headers: headers,
		Method:  headers.Last(":method"),
		Scheme:  headers.Last(":scheme"),
	}

	if auth := headers.Last(":authority"); auth != "" {
		info.Host, info.Port = SplitHostPort(auth)
	} else if host := headers.Last("host"); host != "" {
		info.Host, info.Port = SplitHostPort(host)
	}

	if info.Port == 0 && !strings.EqualFold(info.Method, "CONNECT") {
		info.Port = InferPortFromScheme(info.Scheme)
	}

	info.Path, info.RawQuery, _ = strings.Cut(headers.Last(":path"), "?")
	if info.RawQuery == "" {
		return info, nil
	}
	var err error
	info.Query, err = url.ParseQuery(info.RawQuery)
	return info, err
}
