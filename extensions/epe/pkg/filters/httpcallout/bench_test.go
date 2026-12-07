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
	"context"
	"strconv"
	"testing"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

func BenchmarkBuildRequestHeaders(b *testing.B) {
	for _, count := range []int{8, 32} {
		for _, mode := range []HeaderMode{HeaderModeNone, HeaderModeAll, HeaderModeAllowlist, HeaderModeDenylist} {
			b.Run(strconv.Itoa(count)+"/"+string(mode), func(b *testing.B) {
				req := testStream().Request
				cfg := HeadersConfig{Mode: mode}
				for i := range count {
					name := "x-value-" + strconv.Itoa(i)
					req.Headers[name] = "benchmark"
					if mode == HeaderModeAllowlist && i%2 == 0 {
						cfg.Allowlist = append(cfg.Allowlist, name)
					}
				}
				if mode == HeaderModeDenylist {
					cfg.Denylist = []string{"authorization", "cookie"}
				}
				b.ReportAllocs()
				for b.Loop() {
					requestHeaders(req, cfg)
				}
			})
		}
	}
}

// benchmarkClient exercises the JSON path without including endpoint latency.
type benchmarkClient struct{}

func (benchmarkClient) Call(
	_ context.Context,
	_ string,
	_ string,
	event *ext.ProcessingRequest,
) (*ext.ProcessingResponse, error) {
	if _, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(event); err != nil {
		return nil, err
	}
	var raw string
	switch {
	case event.GetRequestHeaders() != nil:
		raw = `{"request_headers":{}}`
	case event.GetRequestBody() != nil:
		raw = `{"request_body":{}}`
	case event.GetResponseHeaders() != nil:
		raw = `{"response_headers":{}}`
	case event.GetResponseBody() != nil:
		raw = `{"response_body":{}}`
	}
	var reply ext.ProcessingResponse
	err := protojson.Unmarshal([]byte(raw), &reply)
	return &reply, err
}

// BenchmarkCalloutCPUPath covers the filter, metadata, ProtoJSON encoding and reply translation.
func BenchmarkCalloutCPUPath(b *testing.B) {
	for _, size := range []int{0, 1 << 10, 64 << 10, 1 << 20} {
		for _, direction := range []string{"request", "response"} {
			b.Run(direction+"/"+strconv.Itoa(size), func(b *testing.B) {
				phase := &PhaseConfig{Headers: HeadersConfig{Mode: HeaderModeAll}, Body: size > 0}
				cfg := Config{Request: phase, Response: phase, MaxBodyBytes: 1 << 20}
				f := &Filter{cfg: cfg, client: benchmarkClient{}}
				st := testStream()
				headers, body := f.OnRequestHeaders, f.OnRequestBody
				if direction == "response" {
					headers, body = f.OnResponseHeaders, f.OnResponseBody
				}
				data := filter.Body{Bytes: make([]byte, size), Complete: true, EndOfStream: true}
				ctx := b.Context()
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					if _, err := headers(ctx, st); err != nil {
						b.Fatal(err)
					}
					if phase.Body {
						if _, err := body(ctx, st, data); err != nil {
							b.Fatal(err)
						}
					}
				}
			})
		}
	}
}
