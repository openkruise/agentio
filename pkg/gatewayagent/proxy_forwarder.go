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
package gatewayagent

import (
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	agentiolog "github.com/openkruise/agentio/pkg/log"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

const proxyPermitHeader = "X-Agentio-Proxy-Permit"

var proxyForwardLog = agentiolog.New("gateway-upstream-proxy")

type proxyGrant struct {
	permit        *upstreamproxy.Permit
	gateway       *upstreamproxy.Gateway
	binding       upstreamproxy.Binding
	expires       time.Time
	uncachedTimer *time.Timer
}

// An uncached gateway belongs to one grant and can be closed once it is done.
func (g proxyGrant) closeUncached() {
	if g.uncachedTimer != nil {
		g.uncachedTimer.Stop()
		g.gateway.Close()
	}
}

// proxyForwarder is the private gateway HTTP adapter. Commit is an in-process
// trusted-adapter operation, never an HTTP endpoint. Requests cannot choose an
// outlet through headers; they can only consume a short-lived single-use grant.
// Run starts this listener alongside the separate native-filter control socket.
type proxyForwarder struct {
	mu     sync.Mutex
	grants map[string]proxyGrant
	active map[*upstreamproxy.Gateway]int
	closed bool
}

func newProxyForwarder() *proxyForwarder {
	return &proxyForwarder{
		grants: map[string]proxyGrant{},
		active: map[*upstreamproxy.Gateway]int{},
	}
}

// A grant moves from pending to active under the same lock, so eviction
// cannot retire a gateway between consuming its ticket and forwarding.
func (f *proxyForwarder) busyGateways(now time.Time) map[*upstreamproxy.Gateway]struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	busy := make(map[*upstreamproxy.Gateway]struct{}, len(f.active))
	for gateway := range f.active {
		busy[gateway] = struct{}{}
	}
	for _, grant := range f.grants {
		if grant.uncachedTimer == nil && now.Before(grant.expires) {
			busy[grant.gateway] = struct{}{}
		}
	}
	return busy
}

func (f *proxyForwarder) commit(
	gateway *upstreamproxy.Gateway,
	decision upstreamproxy.Decision,
	original upstreamproxy.Binding,
	uncached bool,
) (string, error) {
	permit, err := gateway.Prepare(decision, original)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return "", fmt.Errorf("proxy forwarder closed")
	}
	now := time.Now()
	for key, grant := range f.grants {
		if !now.Before(grant.expires) {
			delete(f.grants, key)
			grant.closeUncached()
		}
	}
	if len(f.grants) >= 1024 {
		return "", fmt.Errorf("proxy decision queue full")
	}
	ticket := rand.Text()
	grant := proxyGrant{
		permit:  permit,
		gateway: gateway,
		binding: original,
		expires: now.Add(15 * time.Second),
	}
	if uncached {
		grant.uncachedTimer = time.AfterFunc(time.Until(grant.expires), func() {
			f.mu.Lock()
			pending := f.grants[ticket]
			delete(f.grants, ticket)
			f.mu.Unlock()
			pending.closeUncached()
		})
	}
	f.grants[ticket] = grant
	return ticket, nil
}

func removeHopHeaders(h http.Header) map[string]struct{} {
	connectionHeaders := make(map[string]struct{})
	for _, connection := range h.Values("Connection") {
		for name := range strings.SplitSeq(connection, ",") {
			connectionHeaders[http.CanonicalHeaderKey(strings.TrimSpace(name))] = struct{}{}
		}
	}
	for name := range h {
		if !forwardHeader(name, connectionHeaders) {
			delete(h, name)
		}
	}
	return connectionHeaders
}

func forwardHeader(name string, connectionHeaders map[string]struct{}) bool {
	if _, nominated := connectionHeaders[http.CanonicalHeaderKey(name)]; nominated {
		return false
	}
	lower := strings.ToLower(name)
	switch lower {
	case "connection",
		"proxy-connection",
		"proxy-authenticate",
		"proxy-authorization",
		"keep-alive",
		"te",
		"trailer",
		"transfer-encoding",
		"upgrade":
		return false
	}
	return !strings.HasPrefix(lower, "x-agentio-proxy-")
}

func forwardTrailer(name string, connectionHeaders map[string]struct{}) bool {
	return httpguts.ValidHeaderFieldName(name) && httpguts.ValidTrailerHeader(name) &&
		forwardHeader(name, connectionHeaders)
}

type proxyRequestBody struct {
	io.ReadCloser
	incoming          *http.Request
	trailers          http.Header
	connectionHeaders map[string]struct{}
}

func (b proxyRequestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		for name, values := range b.incoming.Trailer {
			if forwardTrailer(name, b.connectionHeaders) {
				b.trailers[name] = values
			}
		}
	}
	return n, err
}

func (f *proxyForwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values(proxyPermitHeader)
	if len(values) != 1 {
		http.Error(w, "missing proxy grant", http.StatusForbidden)
		return
	}
	f.mu.Lock()
	grant, found := f.grants[values[0]]
	delete(f.grants, values[0])
	valid := !f.closed && found && time.Now().Before(grant.expires)
	trackActive := valid && grant.uncachedTimer == nil
	if trackActive {
		f.active[grant.gateway]++
	}
	f.mu.Unlock()
	defer grant.closeUncached()
	if !valid {
		http.Error(w, "invalid proxy grant", http.StatusForbidden)
		return
	}
	if trackActive {
		defer func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.active[grant.gateway]--
			if f.active[grant.gateway] == 0 {
				delete(f.active, grant.gateway)
			}
		}()
	}
	if r.Method != grant.binding.Method || r.RequestURI != grant.binding.Path || r.URL.IsAbs() {
		http.Error(w, "proxy target mismatch", http.StatusForbidden)
		return
	}
	// Envoy forwards the verified destination port in :authority after the grant.
	actual, err := upstreamproxy.CanonicalAuthority(r.Host, grant.binding.Scheme, 0)
	expected, bindingErr := upstreamproxy.CanonicalAuthority(grant.binding.Authority, grant.binding.Scheme, 0)
	if err != nil || bindingErr != nil || actual != expected {
		http.Error(w, "proxy authority mismatch", http.StatusForbidden)
		return
	}
	response, err := grant.gateway.Forward(proxyOutboundRequest(r, grant.binding), grant.permit)
	if err != nil {
		http.Error(w, "upstream proxy failed", http.StatusBadGateway)
		return
	}
	defer closeResource(response.Body)
	writeProxyResponse(w, response)
}

func proxyOutboundRequest(r *http.Request, binding upstreamproxy.Binding) *http.Request {
	out := r.Clone(r.Context())
	out.URL.Scheme = binding.Scheme
	out.URL.Host = binding.Authority
	out.Host = binding.Authority
	out.RequestURI = ""
	requestConnectionHeaders := removeHopHeaders(out.Header)
	if out.Body != nil && out.Body != http.NoBody {
		out.Trailer = make(http.Header, len(r.Trailer))
		for name := range r.Trailer {
			if forwardTrailer(name, requestConnectionHeaders) {
				out.Trailer[name] = nil
			}
		}
		if len(out.Trailer) != 0 {
			out.ContentLength = -1
			out.Header.Del("Content-Length")
		}
		out.Body = proxyRequestBody{out.Body, r, out.Trailer, requestConnectionHeaders}
	}
	return out
}

func writeProxyResponse(w http.ResponseWriter, response *http.Response) {
	responseConnectionHeaders := removeHopHeaders(response.Header)
	for name, values := range response.Header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	announced := make(map[string]struct{}, len(response.Trailer))
	for name := range response.Trailer {
		if forwardTrailer(name, responseConnectionHeaders) {
			w.Header().Add("Trailer", name)
			announced[name] = struct{}{}
		}
	}
	if len(announced) != 0 {
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(response.StatusCode)
	var destination io.Writer = w
	if response.ContentLength < 0 || len(announced) != 0 ||
		strings.EqualFold(
			strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]),
			"text/event-stream",
		) {
		controller := http.NewResponseController(w)
		if err := controller.Flush(); err != nil {
			panic(http.ErrAbortHandler)
		}
		destination = proxyFlushWriter{writer: w, controller: controller}
	}
	if _, err := io.Copy(destination, response.Body); err != nil {
		proxyForwardLog.Debug("proxy response interrupted", "error", err)
		// A clean handler return would terminate chunked framing successfully,
		// hiding an incomplete upstream stream from the application.
		panic(http.ErrAbortHandler)
	}
	for name, values := range response.Trailer {
		if !forwardTrailer(name, responseConnectionHeaders) {
			continue
		}
		if _, declared := announced[name]; !declared {
			name = http.TrailerPrefix + name
		}
		w.Header()[name] = values
	}
}

type proxyFlushWriter struct {
	writer     io.Writer
	controller *http.ResponseController
}

func (w proxyFlushWriter) Write(data []byte) (int, error) {
	n, err := w.writer.Write(data)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}

func (f *proxyForwarder) Close() {
	f.mu.Lock()
	f.closed = true
	for _, grant := range f.grants {
		grant.closeUncached()
	}
	clear(f.grants)
	f.mu.Unlock()
}
