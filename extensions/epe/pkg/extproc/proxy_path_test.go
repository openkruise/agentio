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
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

func TestFinalReceiptFollowsAliyunSignedQuery(t *testing.T) {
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
				ProxyProtocol: upstreamproxy.NativeProtocol,
				ProxyManaged:  true,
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
			response := finalizeProxyVerdict(translateProxyHeaders(st, result, logr.Discard()), st, true, ops)[0]
			if response.GetImmediateResponse() != nil {
				t.Fatal(response)
			}
			meta := response.GetDynamicMetadata().Fields["agentio.proxy"].GetStructValue().Fields
			var binding upstreamproxy.Binding
			if proxied {
				var decision upstreamproxy.Decision
				if err := json.Unmarshal([]byte(meta["decision"].GetStringValue()), &decision); err != nil {
					t.Fatal(err)
				}
				binding = decision.Binding
			} else if err := json.Unmarshal([]byte(meta["binding"].GetStringValue()), &binding); err != nil {
				t.Fatal(err)
			}
			wirePath := ""
			for _, h := range response.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
				if h.GetHeader().GetKey() == ":path" {
					wirePath = string(h.GetHeader().GetRawValue())
				}
			}
			if wirePath == "/?"+query || !strings.Contains(wirePath, "AccessKeyId=test-ak") ||
				binding.Path != wirePath {
				t.Fatalf("signed wire path and verdict binding differ: %q %q", wirePath, binding.Path)
			}
			if st.Request.RawQuery != query || st.Request.Headers[":path"] != "/?"+query {
				t.Fatal("matching input changed")
			}
			for _, path := range []string{"/v1?", "/a%2Fb?x=%2F", "/new?Signature=a%2Bb%3D"} {
				binding, err := proxyRequestBinding(st, append(ops, filter.SetPath(path, false).HeaderOps...))
				if err != nil || binding.Path != path {
					t.Fatalf("final path %q: %+v %v", path, binding, err)
				}
			}
		})
	}
}

func TestUnmanagedDirectVerdictExplicitlyOmitsBinding(t *testing.T) {
	st := &filter.Stream{RequestContext: filter.RequestContext{ProxyProtocol: upstreamproxy.NativeProtocol}}
	response := finalizeProxyVerdict(defaultPassThrough, st, true, nil)[0]
	meta := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()
	if meta["outcome"].GetStringValue() != "direct_unmanaged" || meta["binding"] != nil || meta["decision"] != nil {
		t.Fatalf("invalid unmanaged direct verdict: %v", response)
	}
}

func TestDirectReceiptBindsRewrittenAuthority(t *testing.T) {
	st := &filter.Stream{RequestContext: filter.RequestContext{
		Request: httpreq.HTTPRequest{
			Host:    "before.test",
			Port:    80,
			Method:  "GET",
			Scheme:  "http",
			Path:    "/",
			Headers: map[string]string{":authority": "before.test", ":method": "GET", ":scheme": "http", ":path": "/"},
		},
		ProxyManaged:  true,
		ProxyProtocol: upstreamproxy.NativeProtocol,
	}}
	st.Caller.Subject.Workload.UID = "workload"
	st.Policies.MatchesProxy = func(r *httpreq.HTTPRequest) bool { return r.Host == "managed.test" }
	for _, key := range []string{"host", ":authority"} {
		ops := []filter.HeaderOp{{Kind: filter.HeaderSet, Name: key, Value: "direct.test:8080"}}
		response := finalizeProxyVerdict(defaultPassThrough, st, true, ops)[0]
		meta := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue().GetFields()
		var binding upstreamproxy.Binding
		if err := json.Unmarshal([]byte(meta["binding"].GetStringValue()), &binding); err != nil ||
			binding.Authority != "direct.test:8080" || meta["outcome"].GetStringValue() != "direct" || !meta["authority_rewritten"].GetBoolValue() {
			t.Fatalf("wrong direct receipt for %s: %v", key, response)
		}
		if _, err := proxyRequestBinding(st, ops); err == nil {
			t.Fatal("proxied request accepted a target change")
		}
		ops[0].Value = "managed.test"
		if finalizeProxyVerdict(defaultPassThrough, st, true, ops)[0].GetImmediateResponse() == nil {
			t.Fatal("direct receipt issued for a proxy destination")
		}
	}
}
