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
	"encoding/base64"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
)

const (
	slsV1AuthorizationPrefix = "LOG "
	slsV1SecurityTokenHeader = "x-acs-security-token"
)

func slsV1ExtensionHeader(name string) bool {
	return strings.HasPrefix(name, "x-log-") || strings.HasPrefix(name, "x-acs-")
}

// SLSV1UsesRequestHeader reports whether a lower-case inbound header contributes a signing value.
func SLSV1UsesRequestHeader(name string) bool {
	switch name {
	case "content-md5", "content-type", "date":
		return true
	case slsV1SecurityTokenHeader:
		return false // The STS triplet supplies the signed token.
	default:
		return slsV1ExtensionHeader(name)
	}
}

func signSLSV1(req *RequestSnapshot, t Triplet) (*ResignResult, error) {
	signed := *req
	signed.Headers = lowerHeaderKeys(req.Headers)
	if signed.Headers["x-log-signaturemethod"] != "hmac-sha1" {
		return nil, errors.New("slsv1: expected x-log-signaturemethod hmac-sha1")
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

	signed.Headers[slsV1SecurityTokenHeader] = t.SecurityToken
	headers, _ := canonicalHeaders(&signed, slsV1ExtensionHeader)
	// The SDK computes Content-MD5 over the request body that Envoy forwards.
	stringToSign := strings.Join([]string{
		req.Method,
		signed.Headers["content-md5"],
		signed.Headers["content-type"],
		date,
		headers + resource,
	}, "\n")
	mac := hmac.New(sha1.New, []byte(t.AccessKeySecret))
	mac.Write([]byte(stringToSign))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	return &ResignResult{SetHeaders: []HeaderKV{
		{Name: "Authorization", Value: slsV1AuthorizationPrefix + t.AccessKeyID + ":" + signature},
		{Name: slsV1SecurityTokenHeader, Value: t.SecurityToken},
	}}, nil
}
