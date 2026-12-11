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
	"reflect"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/go-logr/logr"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc/attributes"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestProxySelectionPreservesAliyunSignedQuery(t *testing.T) {
	const query = "AccessKeyId=old&Action=DescribeRegions&Signature=old&SignatureMethod=HMAC-SHA1&SignatureVersion=1.0"
	headers := makeRequestHeaders("origin.test:80", "/?"+query, "GET")
	headers.Headers.Headers = append(headers.Headers.Headers,
		&corev3.HeaderValue{Key: ":scheme", RawValue: []byte("http")},
	)
	_, original := attributes.Extract(t.Context(), headers, nil)
	for _, proxied := range []bool{false, true} {
		name := "direct"
		if proxied {
			name = "proxy"
		}
		t.Run(name, func(t *testing.T) {
			_, request := attributes.Extract(t.Context(), headers, nil)
			st := &filter.Stream{RequestContext: filter.RequestContext{Request: request}}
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
						Endpoint:        upstreamproxy.Endpoint{Host: "192.0.2.20", Port: 8080},
						OriginAuthority: "origin.test:80",
					},
				}
			}
			response := translateRequestHeadersResult(result, logr.Discard(), st.Caller)[0]
			if response.GetImmediateResponse() != nil {
				t.Fatal(response)
			}
			address := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()["address"]
			if (address != nil) != proxied {
				t.Fatalf("unexpected proxy selection: %v", address)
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
			if st.Request.RawQuery != query || !reflect.DeepEqual(st.Request.Headers, original.Headers) {
				t.Fatal("matching input changed")
			}
		})
	}
}
