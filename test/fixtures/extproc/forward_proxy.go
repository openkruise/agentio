// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/openkruise/agentio/pkg/log"
)

var forwardProxyLog = log.New("forward-proxy-fixture")

// The fixture records the request target and always forwards to the test origin.
func serveForwardProxy(origin string) error {
	httpOrigin := httputil.NewSingleHostReverseProxy(&url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(origin, "80"),
	})
	server := &http.Server{
		Addr:              ":3128",
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwardProxyLog.Info(r.Method + " request target " + r.RequestURI)
			if r.Method == http.MethodConnect {
				forwardProxyTunnel(w, net.JoinHostPort(origin, "443"))
				return
			}
			if !r.URL.IsAbs() || r.URL.Scheme != "http" {
				http.Error(w, "expected an absolute HTTP URL", http.StatusBadRequest)
				return
			}
			httpOrigin.ServeHTTP(w, r)
		}),
	}
	return server.ListenAndServe()
}

func forwardProxyTunnel(w http.ResponseWriter, target string) {
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	closeConn := func(conn net.Conn) {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			forwardProxyLog.Warn("close CONNECT connection failed", "error", err)
		}
	}
	defer closeConn(upstream)
	client, buffer, err := http.NewResponseController(w).Hijack()
	if err != nil {
		forwardProxyLog.Warn("hijack CONNECT failed", "error", err)
		return
	}
	defer closeConn(client)
	if _, err := fmt.Fprint(buffer, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		forwardProxyLog.Warn("write CONNECT response failed", "error", err)
		return
	}
	if err := buffer.Flush(); err != nil {
		forwardProxyLog.Warn("flush CONNECT response failed", "error", err)
		return
	}
	go func() {
		defer closeConn(upstream)
		if _, err := io.Copy(upstream, buffer); err != nil {
			forwardProxyLog.Warn("copy CONNECT request failed", "error", err)
		}
	}()
	if _, err := io.Copy(client, upstream); err != nil {
		forwardProxyLog.Warn("copy CONNECT response failed", "error", err)
	}
}
