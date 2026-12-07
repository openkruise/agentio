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
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestHandler(t *testing.T) {
	h := &Handler{}
	s := httptest.NewServer(h)
	defer s.Close()
	for _, event := range []string{"request_headers", "request_body", "response_headers", "response_body"} {
		raw := []byte(`{"` + event + `":{}}`)
		for _, mode := range []string{"continue", "mutate", "respond", "delay?duration=1ms"} {
			resp, err := http.Post(s.URL+"/"+mode, "application/json", bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(resp.Body)
			closeBody(t, resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			var reply ext.ProcessingResponse
			if err := protojson.Unmarshal(got, &reply); err != nil {
				t.Fatal(err)
			}
			if mode == "respond" {
				if reply.GetImmediateResponse().GetStatus().GetCode() != http.StatusForbidden {
					t.Fatalf("%s: want immediate 403, got %s", event, got)
				}
				continue
			}
			msg := reply.ProtoReflect()
			kind := msg.WhichOneof(msg.Descriptor().Oneofs().ByName("response"))
			if kind == nil || string(kind.Name()) != event {
				t.Fatalf("%s: missing %s reply: %s", mode, event, got)
			}
			common := map[string]*ext.CommonResponse{
				"request_headers":  reply.GetRequestHeaders().GetResponse(),
				"request_body":     reply.GetRequestBody().GetResponse(),
				"response_headers": reply.GetResponseHeaders().GetResponse(),
				"response_body":    reply.GetResponseBody().GetResponse(),
			}[event]
			if mode == "mutate" && common.GetHeaderMutation() == nil && common.GetBodyMutation() == nil {
				t.Fatalf("%s: missing mutation", event)
			}
		}
	}
	for _, body := range []string{`{}`, `{"request_headers":{}} {}`, `{"request_trailers":{}}`} {
		resp, err := http.Post(s.URL+"/continue", "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		closeBody(t, resp.Body)
		if resp.StatusCode != 400 {
			t.Fatalf("invalid input status=%d", resp.StatusCode)
		}
	}
	if h.Calls.Load() != 16 || h.Active.Load() != 0 {
		t.Fatalf("calls=%d active=%d", h.Calls.Load(), h.Active.Load())
	}
}

func closeBody(t *testing.T, body io.Closer) {
	t.Helper()
	if err := body.Close(); err != nil {
		t.Errorf("close response body: %v", err)
	}
}
