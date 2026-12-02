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

package admin

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/apimachinery/pkg/util/httpstream/spdy"
	"k8s.io/client-go/rest"
)

func closeForTest(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Error(err)
	}
}

// Exercise the supported SPDY fallback and a real HTTP exchange over the local port.
func TestAutomaticForward(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/namespaces/system/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("labelSelector") != "app=agentiod" {
			t.Error("missing agentiod selector")
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprint(
			w,
			`{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"name":"waiting"}},{"metadata":{"name":"ready"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`,
		); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc(
		"GET /api/v1/namespaces/system/pods/ready/portforward",
		func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "WebSocket unsupported", http.StatusBadRequest)
		},
	)
	mux.HandleFunc(
		"POST /api/v1/namespaces/system/pods/ready/portforward",
		func(w http.ResponseWriter, r *http.Request) {
			if _, err := httpstream.Handshake(r, w, []string{"portforward.k8s.io"}); err != nil {
				t.Error(err)
				return
			}
			conn := spdy.NewResponseUpgrader().
				UpgradeResponse(w, r, func(stream httpstream.Stream, replied <-chan struct{}) error {
					go func() {
						<-replied
						defer closeForTest(t, stream)
						if stream.Headers().Get("streamType") != "data" {
							return
						}
						if stream.Headers().Get("port") != "15014" {
							t.Error("unexpected monitoring port")
						}
						req, err := http.ReadRequest(bufio.NewReader(stream))
						if err != nil {
							t.Error(err)
							return
						}
						defer closeForTest(t, req.Body)
						if _, err := fmt.Fprintf(
							stream,
							"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
							len(req.URL.Path),
							req.URL.Path,
						); err != nil {
							t.Error(err)
						}
					}()
					return nil
				})
			if conn != nil {
				// The client closes the upgraded connection when the forward stops.
				<-conn.CloseChan()
			}
		},
	)
	kube := httptest.NewServer(mux)
	defer kube.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	connect, err := DiagnosticConnection(ctx, &rest.Config{Host: kube.URL}, "system", "")
	if err != nil {
		t.Fatal(err)
	}
	base, err := connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/debug/sandboxz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeForTest(t, resp.Body)
	data, err := io.ReadAll(resp.Body)
	if err != nil || string(data) != "/debug/sandboxz" {
		t.Fatalf("forwarded response %q, %v", data, err)
	}
	if again, err := connect(ctx); again != base || err != nil {
		t.Fatalf("second request opened a different Pod connection: %s, %v", again, err)
	}
}
