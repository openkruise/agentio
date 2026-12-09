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
	"slices"
	"strings"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
)

func TestSignResignsSLSV4(t *testing.T) {
	const scope = "/20240603/cn-hongkong/sls/aliyun_v4_request"
	// SDK fixtures use aliyun-log-go-sdk v0.1.132. Explicit fixtures use the
	// SLS V4 reference format on input and the service's implicit format on output.
	for _, tc := range []struct {
		method      string
		digest      string
		sdkSig      string
		explicitSig string
	}{
		{
			method:      "GET",
			digest:      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			sdkSig:      "3cdd7a1da07551094dfa21d2395c5a7d4778568a70ceb29331108021d950806e",
			explicitSig: "c7ed21ec6e885aa7464b9e2c5615ef25efe39581f5ec25ad5e386e2715e294ab",
		},
		{
			method:      "POST",
			digest:      "cdbea3ded20b6ede584f457ac44b0a9fad06a6d2adb712d5187744cce8deb15b",
			sdkSig:      "7eeca20228cf66db8287b8b1d886ad6803feb22d95504be7cca49f28df63abc8",
			explicitSig: "5517a2603f8fffaa65d7d1587869027df893709c14631c7b0896cde0e7752687",
		},
	} {
		for _, format := range []string{"sdk", "explicit"} {
			t.Run(tc.method+"/"+format, func(t *testing.T) {
				var st filter.Stream
				st.Request.Host = "demo.cn-hongkong.log.aliyuncs.com"
				st.Request.Method = tc.method
				st.Request.Path = "/logstores/store/index"
				st.Request.RawQuery = "type=histogram&topic=&query=a%2Bb+and+c"
				h := httpreq.Headers{
					":authority":        {st.Request.Host},
					"x-log-date":        {"20240603T120100Z"},
					"x-log-apiversion":  {"0.6.0"},
					"x-log-bodyrawsize": {"0"},
				}
				st.Request.Headers = h
				names := "date;host;x-log-apiversion;x-log-bodyrawsize;x-log-date;x-log-signaturemethod"
				var body []byte
				if tc.method == "POST" {
					st.Request.Path = "/logstores/store/logs"
					st.Request.RawQuery = ""
					h["content-type"] = []string{"application/json"}
					h["x-log-bodyrawsize"] = []string{"15"}
					names = "content-type;" + names
					body = []byte(`{"query":"a+b"}`)
				}

				h["authorization"] = []string{
					"SLS4-HMAC-SHA256 Credential=oldAK" + scope + ",Signature=" + strings.Repeat("0", 64),
				}
				if format == "explicit" {
					h["authorization"] = []string{
						"SLS4-HMAC-SHA256 Credential=oldAK" + scope + ", SignedHeaders=" + names + ", Signature=" + tc.explicitSig,
					}
					h["date"] = []string{"Mon, 03 Jun 2024 12:01:00 GMT"}
					h["x-log-signaturemethod"] = []string{"hmac-sha256"}
				} else {
					h["x-acs-security-token"] = []string{"oldToken"}
					h["x-log-content-sha256"] = []string{tc.digest}
				}
				signer := New()
				needBody, err := signer.WantsBody(&st)
				if err != nil || needBody != (tc.method == "POST" && format == "explicit") {
					t.Fatalf("WantsBody = %v, %v", needBody, err)
				}
				if !needBody {
					body = nil
				}
				mutations, err := signer.Sign(t.Context(), &st, body, nil, stsCred(), nil)
				if err != nil {
					t.Fatal(err)
				}
				want := []filter.HeaderOp{
					{
						Kind:  filter.HeaderSet,
						Name:  "Authorization",
						Value: "SLS4-HMAC-SHA256 Credential=newAK" + scope + ",Signature=" + tc.sdkSig,
					},
					{Kind: filter.HeaderSet, Name: "x-acs-security-token", Value: "newTok"},
				}
				if format == "explicit" {
					want = append(
						want,
						filter.HeaderOp{Kind: filter.HeaderSet, Name: "x-log-content-sha256", Value: tc.digest},
					)
				}
				if len(mutations) != 1 || !slices.Equal(mutations[0].HeaderOps, want) {
					t.Fatalf("got %+v, want %+v", mutations, want)
				}
			})
		}
	}
}

func TestRejectInvalidSLSSignatures(t *testing.T) {
	const credential = "Credential=oldAK/20240603/cn-hongkong/sls/aliyun_v4_request"
	sig := "Signature=" + strings.Repeat("0", 64)
	for _, tc := range []struct {
		name   string
		auth   string
		method string
		digest string
	}{
		{name: "unknown LOG method", auth: "LOG oldAK:signature", method: "hmac-md5"},
		{name: "wrong service", auth: "SLS4-HMAC-SHA256 " + strings.Replace(credential, "/sls/", "/oss/", 1) + "," + sig},
		{name: "scope date mismatch", auth: "SLS4-HMAC-SHA256 " + strings.Replace(credential, "20240603", "20240604", 1) + "," + sig},
		{name: "missing signature", auth: "SLS4-HMAC-SHA256 " + credential},
		{name: "explicit header outside the service signed set", auth: "SLS4-HMAC-SHA256 " + credential + ",SignedHeaders=host;x-extra;x-log-date," + sig},
		{name: "invalid payload digest", auth: "SLS4-HMAC-SHA256 " + credential + "," + sig, digest: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st filter.Stream
			st.Request.Host = "demo.cn-hongkong.log.aliyuncs.com"
			st.Request.Method = "GET"
			st.Request.Path = "/"
			st.Request.Headers = httpreq.Headers{
				"authorization":         {tc.auth},
				"x-log-signaturemethod": {tc.method},
				"x-log-date":            {"20240603T120100Z"},
				"x-log-content-sha256":  {tc.digest},
				"x-extra":               {"value"},
			}
			if _, err := New().Sign(t.Context(), &st, nil, nil, stsCred(), nil); err == nil {
				t.Fatal("invalid SLS request accepted")
			}
		})
	}
}
