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

package extproc

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
)

func TestProxySelectionPreservesAliyunSignedQuery(t *testing.T) {
	const query = "AccessKeyId=old&Action=DescribeRegions&Signature=old&SignatureMethod=HMAC-SHA1&SignatureVersion=1.0"
	for _, proxied := range []bool{false, true} {
		name := "direct"
		if proxied {
			name = "proxy"
		}
		t.Run(name, func(t *testing.T) {
			st := &filter.Stream{RequestContext: filter.RequestContext{
				Request: httpreq.HTTPRequest{
					Method:   "GET",
					Host:     "origin.test",
					Port:     80,
					Scheme:   "http",
					Path:     "/",
					RawQuery: query,
					Headers: map[string]string{
						":method":    "GET",
						":scheme":    "http",
						":authority": "origin.test:80",
						":path":      "/?" + query,
					},
				},
			}}
			st.Caller.Subject.Workload.UID = "workload"
			mutations, err := aliyun.New().Sign(t.Context(), st, nil, nil, tokentransform.Credential{
				AccessKeyID:     "test-ak",
				AccessKeySecret: "test-sk",
				SecurityToken:   "test-token",
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var ops []filter.HeaderOp
			for _, m := range mutations {
				ops = append(ops, m.HeaderOps...)
			}
			result := &engine.RequestHeadersResult{Disposition: engine.DispositionMutated, HeaderOps: ops}
			if proxied {
				result.Route = &filter.RouteMutation{
					Proxy: &filter.ProxySelection{
						URL:     "http://192.0.2.20:8080",
						Address: netip.MustParseAddrPort("192.0.2.20:8080"),
					},
				}
			}
			response := translateProxyHeaders(st, result, logr.Discard())[0]
			if response.GetImmediateResponse() != nil {
				t.Fatal(response)
			}
			decision := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()["decision"]
			if (decision != nil) != proxied {
				t.Fatalf("unexpected proxy selection: %v", decision)
			}
			wirePath := ""
			for _, h := range response.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
				if h.GetHeader().GetKey() == ":path" {
					wirePath = string(h.GetHeader().GetRawValue())
				}
			}
			if wirePath == "/?"+query || !strings.Contains(wirePath, "AccessKeyId=test-ak") {
				t.Fatalf("missing signed path mutation: %q", wirePath)
			}
			if st.Request.RawQuery != query || st.Request.Headers[":path"] != "/?"+query {
				t.Fatal("matching input changed")
			}
		})
	}
}
