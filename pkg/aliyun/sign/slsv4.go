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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	slsV4Algorithm     = "SLS4-HMAC-SHA256"
	slsV4PayloadHeader = "x-log-content-sha256"
)

func signSLSV4(req *RequestSnapshot, t Triplet) (*ResignResult, error) {
	signed := *req
	signed.Headers = lowerHeaderKeys(req.Headers)
	signed.Headers["host"] = hostOf(&signed)
	scope, region, err := slsV4Credential(signed.Headers)
	if err != nil {
		return nil, err
	}
	return signSLSRequest(&signed, t, scope, region)
}

// SLSV4 signs a new SLS request using the specified region and UTC instant.
func SLSV4(req *RequestSnapshot, t Triplet, region string, at time.Time) (*ResignResult, error) {
	signed := *req
	signed.Headers = lowerHeaderKeys(req.Headers)
	signed.Headers["host"] = hostOf(&signed)
	date := at.UTC().Format("20060102T150405Z")
	signed.Headers["x-log-date"] = date
	result, err := signSLSRequest(&signed, t, date[:8]+"/"+region+"/sls/aliyun_v4_request", region)
	if err != nil {
		return nil, err
	}
	result.SetHeaders = append(result.SetHeaders, HeaderKV{Name: "x-log-date", Value: date})
	return result, nil
}

func signSLSRequest(req *RequestSnapshot, t Triplet, scope, region string) (*ResignResult, error) {
	const tokenHeader = "x-acs-security-token"
	signed := *req
	date := signed.Headers["x-log-date"]
	digest := signed.Headers[slsV4PayloadHeader]
	addDigest := digest == ""
	if addDigest {
		digest = fmt.Sprintf("%x", sha256.Sum256(req.Body))
	} else if sum, err := hex.DecodeString(digest); err != nil || len(sum) != sha256.Size {
		return nil, errors.New("slsv4: invalid x-log-content-sha256")
	}
	if t.SecurityToken != "" {
		signed.Headers[tokenHeader] = t.SecurityToken
	} else {
		delete(signed.Headers, tokenHeader)
	}
	signed.Headers[slsV4PayloadHeader] = digest
	// SLS omits x-log-signaturemethod from the V4 canonical block even when sent.
	delete(signed.Headers, "x-log-signaturemethod")
	headers, list := canonicalHeaders(&signed, slsV4SignedHeader)
	uri, err := url.ParseRequestURI(req.Path)
	if err != nil {
		return nil, fmt.Errorf("slsv4: invalid request path: %w", err)
	}
	query, err := slsV4CanonicalQuery(req.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("slsv4: invalid query: %w", err)
	}
	canonical := strings.Join([]string{req.Method, uri.EscapedPath(), query, headers, list, digest}, "\n")
	toSign := strings.Join(
		[]string{slsV4Algorithm, date, scope, fmt.Sprintf("%x", sha256.Sum256([]byte(canonical)))},
		"\n",
	)
	key := deriveV4SigningKey(t.AccessKeySecret, date[:8], region, "sls")
	signature := hex.EncodeToString(hmacSHA256(key, []byte(toSign)))
	auth := slsV4Algorithm + " Credential=" + t.AccessKeyID + "/" + scope + ",Signature=" + signature
	result := &ResignResult{
		SetHeaders: []HeaderKV{{Name: "Authorization", Value: auth}},
	}
	if t.SecurityToken != "" {
		result.SetHeaders = append(result.SetHeaders, HeaderKV{Name: tokenHeader, Value: t.SecurityToken})
	}
	if addDigest {
		result.SetHeaders = append(result.SetHeaders, HeaderKV{Name: slsV4PayloadHeader, Value: digest})
	}
	return result, nil
}

func slsV4Credential(headers map[string]string) (string, string, error) {
	auth := strings.TrimSpace(headers["authorization"])
	_, fields, _ := strings.Cut(auth, " ")
	params := make(map[string]string)
	for part := range strings.SplitSeq(fields, ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || value == "" || params[name] != "" ||
			(name != "Credential" && name != "Signature" && name != "SignedHeaders") {
			return "", "", errors.New("slsv4: invalid Authorization parameters")
		}
		params[name] = value
	}
	ak, scope, _ := strings.Cut(params["Credential"], "/")
	parts := strings.Split(scope, "/")
	if ak == "" || len(parts) != 4 || parts[1] == "" || parts[2] != "sls" || parts[3] != "aliyun_v4_request" {
		return "", "", errors.New("slsv4: invalid credential scope")
	}
	if sig, err := hex.DecodeString(params["Signature"]); err != nil || len(sig) != sha256.Size {
		return "", "", errors.New("slsv4: invalid Signature")
	}
	date := headers["x-log-date"]
	stamp, err := time.Parse("20060102T150405Z", date)
	if err != nil || stamp.Format("20060102") != parts[0] {
		return "", "", errors.New("slsv4: x-log-date must match the credential scope date")
	}

	if explicit := params["SignedHeaders"]; explicit != "" {
		if err := validateSLSV4SignedHeaders(explicit, headers); err != nil {
			return "", "", err
		}
	}
	return scope, parts[1], nil
}

func validateSLSV4SignedHeaders(explicit string, headers map[string]string) error {
	names := strings.Split(explicit, ";")
	if !slices.Contains(names, "host") || !slices.Contains(names, "x-log-date") {
		return errors.New("slsv4: SignedHeaders must include host and x-log-date")
	}
	for _, name := range names {
		_, present := headers[name]
		if !present || (name != "date" && !slsV4SignedHeader(name)) {
			return fmt.Errorf("slsv4: unsupported signed header %q", name)
		}
	}
	return nil
}

func slsV4SignedHeader(name string) bool {
	return name == "host" || name == "content-type" || strings.HasPrefix(name, "x-acs-") ||
		(strings.HasPrefix(name, "x-log-") && !strings.HasPrefix(name, "x-log-meta-"))
}

// Match the SLS SDK: sort decoded keys, encode values, and emit empty values as bare keys.
func slsV4CanonicalQuery(raw string) (string, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", err
	}
	var pairs []string
	for _, key := range slices.Sorted(maps.Keys(values)) {
		val := values.Get(key)
		if val != "" {
			key += "=" + percentEncode(val)
		}
		pairs = append(pairs, key)
	}
	return strings.Join(pairs, "&"), nil
}
