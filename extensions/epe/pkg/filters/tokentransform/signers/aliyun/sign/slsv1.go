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

package sign

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"maps"
	"net/url"
	"slices"
	"strings"
)

const slsV1AuthorizationPrefix = "LOG "

func signSLSV1(req *RequestSnapshot, t Triplet) (*ResignResult, error) {
	const securityTokenHeader = "x-acs-security-token"

	signed := *req
	signed.Headers = lowerHeaderKeys(req.Headers)
	var newHash func() hash.Hash
	switch method := signed.Headers["x-log-signaturemethod"]; method {
	case "hmac-sha1":
		newHash = sha1.New
	case "hmac-sha256":
		newHash = sha256.New
	default:
		return nil, fmt.Errorf("slsv1: unsupported x-log-signaturemethod %q", method)
	}
	date := signed.Headers["date"]
	if date == "" {
		return nil, errors.New("slsv1: missing Date header")
	}

	// SLS uses x-log-date in the Date line and excludes it from the signed header block.
	if logDate := signed.Headers["x-log-date"]; logDate != "" {
		date = logDate
	}
	delete(signed.Headers, "x-log-date")

	uri, err := url.ParseRequestURI(req.Path)
	if err != nil {
		return nil, errors.New("slsv1: invalid request path")
	}
	resource := uri.EscapedPath()
	if req.RawQuery != "" {
		values, err := url.ParseQuery(req.RawQuery)
		if err != nil {
			return nil, errors.New("slsv1: invalid query parameters")
		}
		// The SLS Go SDK groups decoded query values in key order.
		var query strings.Builder
		for i, key := range slices.Sorted(maps.Keys(values)) {
			if i > 0 {
				query.WriteByte('&')
			}
			for _, value := range values[key] {
				query.WriteString(key + "=" + value)
			}
		}
		resource += "?" + query.String()
	}

	signed.Headers[securityTokenHeader] = t.SecurityToken
	headers, _ := canonicalHeaders(&signed, func(name string) bool {
		return strings.HasPrefix(name, "x-log-") || strings.HasPrefix(name, "x-acs-")
	})
	// The SDK computes Content-MD5 over the request body that Envoy forwards.
	stringToSign := strings.Join([]string{
		req.Method,
		signed.Headers["content-md5"],
		signed.Headers["content-type"],
		date,
		headers + resource,
	}, "\n")
	mac := hmac.New(newHash, []byte(t.AccessKeySecret))
	mac.Write([]byte(stringToSign))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return &ResignResult{SetHeaders: []HeaderKV{
		{Name: "Authorization", Value: slsV1AuthorizationPrefix + t.AccessKeyID + ":" + signature},
		{Name: securityTokenHeader, Value: t.SecurityToken},
	}}, nil
}
