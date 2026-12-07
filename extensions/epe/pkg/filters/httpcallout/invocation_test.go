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
package httpcallout

import (
	"reflect"
	"slices"
	"testing"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

func testStream() *filter.Stream {
	return &filter.Stream{
		RequestContext: filter.RequestContext{
			RequestID: "caller-id",
			Caller: filter.CallerContext{Subject: subject.Subject{
				Workload: subject.Workload{
					Name:      "pod",
					Namespace: "ns",
					IP:        "10.0.0.1",
					Labels:    map[string]string{"app": "demo"},
					UID:       "private",
				},
				Sandbox: &subject.Sandbox{UID: "sandbox/x"},
			}},
			Request: httpreq.HTTPRequest{
				Method: "POST",
				Scheme: "https",
				Headers: map[string]string{
					":method":       "POST",
					":scheme":       "https",
					":authority":    "api.test:8443",
					":path":         "/x?a=%2f&a=2",
					"x-r":           "last",
					"authorization": "private",
				},
				EarlierHeaderValues: map[string][]string{"x-r": {"first", "again"}},
			},
		},
		StreamRuntime: filter.StreamRuntime{
			Info: filter.NewStreamInfo(),
			Response: httpreq.HTTPResponse{
				Status:              201,
				Headers:             map[string]string{":status": "201", "set-cookie": "second", "x-r": "r"},
				EarlierHeaderValues: map[string][]string{"set-cookie": {"first"}},
			},
		},
	}
}

func headerValuesForTest(h *core.HeaderMap) map[string][]string {
	out := map[string][]string{}
	for _, v := range h.Headers {
		out[v.Key] = append(out[v.Key], string(v.RawValue))
	}
	return out
}

func TestEventHeaderDisclosure(t *testing.T) {
	st := testStream()
	for _, tc := range []struct {
		name     string
		cfg      HeadersConfig
		reqKeys  []string
		respKeys []string
	}{
		{"none", HeadersConfig{}, nil, nil},
		{"allow", HeadersConfig{Mode: HeaderModeAllowlist, Allowlist: []string{"x-r", "absent"}}, []string{"x-r"}, []string{"x-r"}},
		{"deny", HeadersConfig{Mode: HeaderModeDenylist, Denylist: []string{"authorization", "x-r"}}, nil, []string{"set-cookie"}},
		{"all", HeadersConfig{Mode: HeaderModeAll}, []string{"authorization", "x-r"}, []string{"set-cookie", "x-r"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := requestHeaders(st.Request, tc.cfg)
			got := headerValuesForTest(req.Headers)
			if len(got) != 4+len(tc.reqKeys) || got[":method"][0] != "POST" || got[":scheme"][0] != "https" ||
				got[":authority"][0] != "api.test:8443" || got[":path"][0] != "/x?a=%2f&a=2" {
				t.Fatalf("request headers %v", got)
			}
			for _, k := range tc.reqKeys {
				if len(got[k]) == 0 {
					t.Fatalf("missing %s in %v", k, got)
				}
			}
			if v, ok := got["x-r"]; ok && !slices.Equal(v, []string{"first", "again", "last"}) {
				t.Errorf("x-r: %v", v)
			}
			resp := responseHeaders(st.Response, tc.cfg)
			got = headerValuesForTest(resp.Headers)
			if len(got) != 1+len(tc.respKeys) || got[":status"][0] != "201" {
				t.Fatalf("response headers %v", got)
			}
			for _, k := range tc.respKeys {
				if len(got[k]) == 0 {
					t.Fatalf("missing %s in %v", k, got)
				}
			}
			if v, ok := got["set-cookie"]; ok && !slices.Equal(v, []string{"first", "second"}) {
				t.Errorf("set-cookie: %v", v)
			}
		})
	}
}

func TestRequestAuthorityFallsBackToHost(t *testing.T) {
	st := testStream()
	delete(st.Request.Headers, ":authority")
	st.Request.Headers["host"] = "[2001:db8::1]:8443"
	st.Request.Headers[":path"] = "/?"
	got := headerValuesForTest(requestHeaders(st.Request, HeadersConfig{}).Headers)
	if !slices.Equal(got[":authority"], []string{"[2001:db8::1]:8443"}) || !slices.Equal(got[":path"], []string{"/?"}) {
		t.Fatal(got)
	}
}

func TestCallerMetadata(t *testing.T) {
	full := testStream().Caller.Subject
	for _, tc := range []struct {
		name string
		s    subject.Subject
		want map[string]any
	}{
		{"complete", full, map[string]any{"subject": map[string]any{"workload": map[string]any{"name": "pod", "namespace": "ns", "labels": map[string]any{"app": "demo"}}, "sandbox": map[string]any{"uid": "sandbox/x"}}, "source": map[string]any{"address": "10.0.0.1"}}},
		{"sandbox", subject.Subject{Sandbox: full.Sandbox}, map[string]any{"subject": map[string]any{"sandbox": map[string]any{"uid": "sandbox/x"}}}},
		{"ip", subject.Subject{Workload: subject.Workload{IP: "addr"}}, map[string]any{"source": map[string]any{"address": "addr"}}},
		{"empty", subject.Subject{Workload: subject.Workload{UID: "internal"}, Sandbox: &subject.Sandbox{}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := callerMetadata(tc.s)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == nil {
				if m != nil {
					t.Fatal(m)
				}
				return
			}
			if len(m.FilterMetadata) != 1 {
				t.Fatal(m)
			}
			if got := m.FilterMetadata["agentio.callout"].AsMap(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("metadata=%v want=%v", got, tc.want)
			}
		})
	}
}
