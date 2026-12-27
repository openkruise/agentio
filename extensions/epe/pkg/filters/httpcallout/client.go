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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"istio.io/istio/pkg/env"

	"github.com/openkruise/agentio/extensions/epe/pkg/httpclient"
)

const defaultMaxResponseBytes = 1 << 20

var maxResponseBytes = env.Register("HTTP_CALLOUT_MAX_RESPONSE_BYTES", defaultMaxResponseBytes,
	"Maximum response body bytes read by HTTP callouts; a non-positive value falls back to 1048576 bytes (1 MiB)")

// Client performs one callout. Implementations must not retry: a retry would
// double a side effect the callout may have already taken.
type Client interface {
	Call(ctx context.Context, provider, id string, inv Invocation) (Decision, error)
}

// Deps carries what the filter needs from wiring. Client is shared across all
// rules and resolves the named provider for each call.
type Deps struct {
	Client Client
}

// HTTPDoer sends requests through named HTTPCallout providers. Implementations own
// endpoint selection, TLS and timeouts. They must not follow redirects or retry
// failed HTTP responses.
type HTTPDoer interface {
	Do(ctx context.Context, provider, method string, headers http.Header, body io.Reader) (*http.Response, error)
}

// HTTPClient encodes callout invocations and decodes decisions. Its providers
// supply the HTTP connections independently of the callout protocol.
type HTTPClient struct {
	providers        HTTPDoer
	maxResponseBytes int64
}

// NewHTTPClient constructs a callout protocol client over named HTTPCallout providers.
// The response limit is read from the environment once when the client is created.
func NewHTTPClient(providers HTTPDoer) *HTTPClient {
	limit := maxResponseBytes.Get()
	if limit <= 0 {
		limit = defaultMaxResponseBytes
	}
	return &HTTPClient{providers: providers, maxResponseBytes: int64(limit)}
}

// Call sends one invocation and decodes the decision. Every failure is returned
// as an error for the framework's fail-open/fail-closed policy to resolve.
//
// Errors name what went wrong but never the endpoint or the remote's response
// text: the same hygiene tokentransform's blockReply documents. The endpoint is
// operator configuration and the response body is third-party text, and the
// caller reading the resulting deny is untrusted.
func (c *HTTPClient) Call(ctx context.Context, provider, id string, inv Invocation) (Decision, error) {
	payload, err := encodeInvocation(inv)
	if err != nil {
		return Decision{}, fmt.Errorf("marshal callout invocation: %w", err)
	}

	resp, err := c.providers.Do(ctx, provider, http.MethodPost, http.Header{
		"Content-Type": {"application/json"},
		"Accept":       {"application/json"},
		"X-Request-Id": {id},
	}, payload)
	if err != nil {
		return Decision{}, fmt.Errorf("callout request failed: %w", scrubURL(err))
	}
	// Drain a little so the connection can be reused, then close.
	defer httpclient.DrainForReuse(resp)

	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("callout endpoint returned status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes))
	if err != nil {
		return Decision{}, fmt.Errorf("read callout response: %w", scrubURL(err))
	}
	if int64(len(raw)) == c.maxResponseBytes {
		// Probe one more byte so an exact-size body succeeds, but a truncated
		// document is never accepted even if the prefix happens to be valid JSON.
		var extra [1]byte
		if n, readErr := io.ReadFull(resp.Body, extra[:]); n > 0 {
			return Decision{}, fmt.Errorf("callout response body exceeds the %d byte limit", c.maxResponseBytes)
		} else if !errors.Is(readErr, io.EOF) {
			return Decision{}, fmt.Errorf("read callout response: %w", scrubURL(readErr))
		}
	}

	var decision Decision
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decision); err != nil || decoder.Decode(new(any)) != io.EOF {
		// The remote's body is not quoted: it is third-party text on a path that
		// ends in a client-visible deny.
		return Decision{}, errors.New("callout response is not a valid decision document")
	}
	return decision, nil
}

// Marshal the metadata only. Stream the body into the transport's read buffer
// so neither the JSON encoder pool nor its result holds a full base64 copy.
func encodeInvocation(inv Invocation) (io.Reader, error) {
	var body Body
	switch {
	case inv.Request != nil && inv.Request.Body != nil && len(*inv.Request.Body) > 0:
		req := *inv.Request
		body, req.Body = *req.Body, &Body{}
		inv.Request = &req
	case inv.Response != nil && inv.Response.Body != nil && len(*inv.Response.Body) > 0:
		resp := *inv.Response
		body, resp.Body = *resp.Body, &Body{}
		inv.Response = &resp
	}
	wire, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return bytes.NewReader(wire), nil
	}
	// The body follows user-controlled labels and headers in both phases.
	const field = `"bodyBase64":""`
	pos := bytes.LastIndex(wire, []byte(field))
	if pos < 0 {
		return nil, errors.New("missing callout body field")
	}
	pos += len(field) - 1
	return &invocationReader{prefix: wire[:pos], body: body, suffix: wire[pos:]}, nil
}

type invocationReader struct {
	prefix []byte
	body   []byte
	suffix []byte
}

// RequestBodyInfo snapshots the unread slices so each redial gets a fresh cursor without copying the body.
func (r *invocationReader) RequestBodyInfo() (int64, func() (io.ReadCloser, error)) {
	length := len(r.prefix) + base64.StdEncoding.EncodedLen(len(r.body)) + len(r.suffix)
	initial := *r
	return int64(length), func() (io.ReadCloser, error) {
		reader := initial
		return io.NopCloser(&reader), nil
	}
}

func (r *invocationReader) Read(p []byte) (int, error) {
	if len(r.prefix) == 0 && len(r.body) > 0 {
		// Only the last group may contain padding.
		n := min(len(r.body), max(1, len(p)/4)*3)
		src := r.body[:n]
		r.body = r.body[n:]
		if len(p) >= 4 {
			base64.StdEncoding.Encode(p, src)
			return base64.StdEncoding.EncodedLen(n), nil
		}
		r.prefix = base64.StdEncoding.AppendEncode(nil, src)
	}
	if len(r.prefix) == 0 {
		if len(r.suffix) == 0 {
			return 0, io.EOF
		}
		r.prefix, r.suffix = r.suffix, nil
	}
	n := copy(p, r.prefix)
	r.prefix = r.prefix[n:]
	return n, nil
}

// scrubURL strips the URL net/http records on transport errors. *url.Error
// stringifies as `Post "https://host/path": ...`, which would put the configured
// endpoint into every log line and, worse, into anything derived from the error.
func scrubURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
