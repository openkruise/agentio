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
package aliyun

import (
	"context"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
)

func stsCred() tokentransform.Credential {
	return tokentransform.Credential{AccessKeyID: "newAK", AccessKeySecret: "newSK", SecurityToken: "newTok"}
}

func TestSignerKindAndRegistration(t *testing.T) {
	if (New()).Kind() != tokentransform.CredentialKindSTS {
		t.Fatal("aliyun signer must declare CredentialKindSTS")
	}
	if !tokentransform.HasSigner(tokentransform.TypeAliyunSTS) {
		t.Fatal("init() must register the AliyunSTS signer")
	}
}

func TestWantsBodyUnknownSchemeErrors(t *testing.T) {
	st := &filter.Stream{}
	st.Request.Headers = map[string]string{}
	if _, err := (New()).WantsBody(st); err == nil {
		t.Fatal("undetectable scheme must error (pre-claim FailStrategy path)")
	}
}

func TestWantsBodyV1RPCPostNeedsBody(t *testing.T) {
	if needs, err := (New()).WantsBody(v1rpcPostStream()); err != nil || !needs {
		t.Fatalf("WantsBody = %v, %v; want true, nil", needs, err)
	}
	if needs, err := (New()).WantsBody(v3Stream()); err != nil || needs {
		t.Fatalf("WantsBody(v3) = %v, %v; want false, nil", needs, err)
	}
}

func TestSignRequiresBodyForV1RPCPost(t *testing.T) {
	_, err := (New()).Sign(context.Background(), v1rpcPostStream(), nil, nil, stsCred(), nil)
	if err == nil || !strings.Contains(err.Error(), "requires request body") {
		t.Fatalf("err = %v, want body-required error", err)
	}
}

func TestSignResignsV3Request(t *testing.T) {
	muts, err := (New()).Sign(context.Background(), v3Stream(), nil, nil, stsCred(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(muts) == 0 {
		t.Fatal("no mutations")
	}
	found := false
	for _, op := range muts[0].HeaderOps {
		// The sign package emits the canonical "Authorization" spelling;
		// the signer passes header names through verbatim.
		if strings.EqualFold(op.Name, "authorization") && op.Kind == filter.HeaderSet && strings.Contains(op.Value, "newAK") {
			found = true
		}
	}
	if !found {
		t.Fatalf("authorization not re-signed with the new AK: %+v", muts)
	}
}

func TestSignResignsSLSV1Request(t *testing.T) {
	// Authorization values come from aliyun-log-go-sdk v0.1.132 SignerV1.
	tests := []struct {
		name              string
		method            string
		path              string
		rawQuery          string
		headers           map[string]string
		wantAuthorization string
	}{
		{
			name:              "GET GetHistograms",
			method:            "GET",
			path:              "/logstores/test-store/index",
			rawQuery:          "type=histogram&to=1717416060&query=status%3A200+and+path%3A%22%2Fa%2Bb%22&topic=&from=1717416000",
			wantAuthorization: "LOG newAK:HGRZMWdw0Epz7kk4eP7qBNvm4h8=",
		},
		{
			name:   "POST GetLogsV2",
			method: "POST",
			path:   "/logstores/test-store/logs",
			headers: map[string]string{
				"content-type":      "application/json",
				"content-md5":       "0590DA3F280FBFCC3605C94C9E2BF646",
				"content-length":    "66",
				"x-log-bodyrawsize": "66",
			},
			wantAuthorization: "LOG newAK:mPiMOv4Dre0iSwLEsP8181kJAKo=",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := &filter.Stream{}
			st.Request.Method = tt.method
			st.Request.Host = "test-project.cn-hangzhou.log.aliyuncs.com"
			st.Request.Path = tt.path
			st.Request.RawQuery = tt.rawQuery
			st.Request.Headers = map[string]string{
				"authorization":         "LOG oldAK:oldSignature",
				"date":                  "Mon, 03 Jun 2024 12:01:00 GMT",
				"x-log-apiversion":      "0.6.0",
				"x-log-bodyrawsize":     "0",
				"x-log-signaturemethod": "hmac-sha1",
				"x-acs-security-token":  "oldTok",
			}
			maps.Copy(st.Request.Headers, tt.headers)

			signer := New()
			if needs, err := signer.WantsBody(st); needs || err != nil {
				t.Fatalf("WantsBody = %v, %v; want false, nil", needs, err)
			}
			muts, err := signer.Sign(t.Context(), st, nil, nil, stsCred(), nil)
			if err != nil {
				t.Fatal(err)
			}
			wantHeaders := []filter.HeaderOp{
				{Kind: filter.HeaderSet, Name: "Authorization", Value: tt.wantAuthorization},
				{Kind: filter.HeaderSet, Name: "x-acs-security-token", Value: "newTok"},
			}
			if len(muts) != 1 || !slices.Equal(muts[0].HeaderOps, wantHeaders) || muts[0].Body != nil ||
				muts[0].Route != nil {
				t.Fatalf("mutations = %+v, want only header replacements %+v", muts, wantHeaders)
			}
			if st.Request.Headers["x-acs-security-token"] != "oldTok" {
				t.Fatal("signing changed the original request headers")
			}

			// Python SDK AuthV1 copies the signed date into x-log-date after signing.
			// HTTP libraries may subsequently replace the standard Date header.
			st.Request.Headers["x-log-date"] = st.Request.Headers["date"]
			for _, wireDate := range []string{st.Request.Headers["date"], "Mon, 03 Jun 2024 12:01:05 GMT"} {
				st.Request.Headers["date"] = wireDate
				muts, err := signer.Sign(t.Context(), st, nil, nil, stsCred(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(muts) != 1 || !slices.Equal(muts[0].HeaderOps, wantHeaders) {
					t.Fatalf("Date %q with x-log-date: got %+v, want %+v", wireDate, muts, wantHeaders)
				}
			}
		})
	}
}

func TestSLSV1ChecksRewrittenEndpoint(t *testing.T) {
	st := &filter.Stream{}
	st.Request.Host = "test-project.cn-hangzhou.log.aliyuncs.com"
	st.Request.Headers = map[string]string{"authorization": "LOG oldAK:oldSignature"}
	st.PendingRequestHeaders = func() []filter.HeaderOp {
		return []filter.HeaderOp{{Kind: filter.HeaderSet, Name: ":authority", Value: "other.example"}}
	}
	if _, err := New().WantsBody(st); err == nil {
		t.Fatal("accepted an SLS request rewritten to a different service")
	}
}

func TestSLSV1AppendedContentType(t *testing.T) {
	st := &filter.Stream{}
	st.Request.Method = "POST"
	st.Request.Host = "demo.cn-hangzhou.log.aliyuncs.com"
	st.Request.Path = "/logstores/test-store/logs"
	st.Request.Headers = map[string]string{
		"authorization":         "LOG oldAK:oldSignature",
		"content-md5":           "0590DA3F280FBFCC3605C94C9E2BF646",
		"content-type":          "application/json",
		"date":                  "Mon, 03 Jun 2024 12:01:00 GMT",
		"x-log-apiversion":      "0.6.0",
		"x-log-bodyrawsize":     "66",
		"x-log-signaturemethod": "hmac-sha1",
	}
	op := filter.HeaderOp{Kind: filter.HeaderAdd, Name: "content-type", Value: "application/json"}
	st.PendingRequestHeaders = func() []filter.HeaderOp { return []filter.HeaderOp{op} }

	signer := New()
	muts, err := signer.Sign(t.Context(), st, nil, nil, stsCred(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []filter.HeaderOp{
		{Kind: filter.HeaderSet, Name: "Authorization", Value: "LOG newAK:mPiMOv4Dre0iSwLEsP8181kJAKo="},
		{Kind: filter.HeaderSet, Name: "x-acs-security-token", Value: "newTok"},
		{Kind: filter.HeaderSet, Name: "content-type", Value: "application/json"},
	}
	if len(muts) != 1 || !slices.Equal(muts[0].HeaderOps, want) {
		t.Fatalf("mutations = %+v, want %+v", muts, want)
	}

	op.Value = "text/plain"
	if _, err := signer.WantsBody(st); err == nil || !strings.Contains(err.Error(), "conflicting values") {
		t.Fatalf("conflicting Content-Type values: got %v", err)
	}
}

func TestSignV1RPCPostRewritesPathWithSignature(t *testing.T) {
	muts, err := (New()).Sign(context.Background(), v1rpcPostStream(), []byte("Action=DescribeRegions"), nil, stsCred(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(muts) < 2 {
		t.Fatalf("muts = %+v, want header ops + path rewrite", muts)
	}
	pathMut := muts[len(muts)-1]
	if pathMut.Route != nil && pathMut.Route.ClearCache {
		t.Fatal("signing must not clear the route cache")
	}
	if len(pathMut.HeaderOps) != 1 ||
		pathMut.HeaderOps[0].Name != ":path" || !strings.Contains(pathMut.HeaderOps[0].Value, "Signature=") {
		t.Fatalf("path mutation = %+v, want :path set with Signature", pathMut)
	}
}

// v3Stream builds a request carrying an ACS3-HMAC-SHA256 Authorization
// header, i.e. the V3 detect case.
func v3Stream() *filter.Stream {
	st := &filter.Stream{}
	st.Request.Method = "GET"
	st.Request.Host = "ecs.aliyuncs.com"
	st.Request.Path = "/"
	st.Request.Headers = map[string]string{
		"authorization":        "ACS3-HMAC-SHA256 Credential=OLDAK,SignedHeaders=host,Signature=stale",
		"host":                 "ecs.aliyuncs.com",
		"x-acs-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"x-acs-accesskey-id":   "OLDAK",
		"x-acs-security-token": "OLDSTS",
	}
	return st
}

func v1rpcPostStream() *filter.Stream {
	q := url.Values{}
	q.Set("Signature", "sig")
	q.Set("SignatureMethod", "HMAC-SHA1")
	q.Set("AccessKeyId", "ak")
	st := &filter.Stream{}
	st.Request.Method = "POST"
	st.Request.Host = "ecs.aliyuncs.com"
	st.Request.Path = "/"
	st.Request.Query = q
	// The signer reads the wire query, so RawQuery is what matters; Query is
	// kept in sync because matching uses it.
	st.Request.RawQuery = q.Encode()
	st.Request.Headers = map[string]string{
		"content-length": "42",
		"content-type":   "application/x-www-form-urlencoded",
	}
	return st
}
