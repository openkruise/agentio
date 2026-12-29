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

package filter

import (
	"net/netip"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
)

// AuthorizationView applies the routing changes visible at a TCP checkpoint or final authorization.
func (s *Stream) AuthorizationView(ops []HeaderOp, route *RouteMutation) *Stream {
	view := *s
	view.Request = RequestAfterMutations(s.Request, ops)
	if view.Upstream != nil && !sameDestination(&view.Request, &s.Request) {
		// The gateway selected this endpoint for the original authority.
		// Resolve the new destination unless policy explicitly pinned one.
		view.Upstream = nil
	}
	if route != nil {
		if route.HasTarget() {
			// Discard the original endpoint even if only the route changed.
			view.Route = route.Selection
			view.Upstream = route.Upstream
		}
		view.Proxy = route.Proxy
	}
	return &view
}

// Only these three headers affect destination authorization. Keep the full
// input map shared and read-only, even for requests with many headers.
func routingHeaders(headers httpreq.Headers, ops []HeaderOp) (authority, method, scheme string, changed bool) {
	authority, method, scheme = headers.Last(":authority"), headers.Last(":method"), headers.Last(":scheme")
	for _, op := range ops {
		if op.Kind != HeaderSet {
			continue
		}
		switch {
		case strings.EqualFold(op.Name, ":authority"), strings.EqualFold(op.Name, "host"):
			authority = op.Value
		case strings.EqualFold(op.Name, ":method"):
			method = op.Value
		case strings.EqualFold(op.Name, ":scheme"):
			scheme = op.Value
		default:
			continue
		}
		changed = true
	}
	if authority == "" {
		authority = headers.Last("host")
	}
	return authority, method, scheme, changed
}

// EffectiveAuthority preserves the wire spelling, including an explicit default port.
func EffectiveAuthority(headers httpreq.Headers, ops []HeaderOp) string {
	authority, _, _, _ := routingHeaders(headers, ops)
	return authority
}

// RequestAfterMutations projects routing fields without changing the matching input.
func RequestAfterMutations(request httpreq.HTTPRequest, ops []HeaderOp) httpreq.HTTPRequest {
	if len(ops) == 0 {
		return request
	}
	authority, method, scheme, changed := routingHeaders(request.Headers, ops)
	if !changed {
		return request
	}
	result := request
	result.Host, result.Port = httpreq.SplitHostPort(authority)
	result.Method, result.Scheme = method, scheme
	if result.Port == 0 && !strings.EqualFold(result.Method, "CONNECT") {
		result.Port = httpreq.InferPortFromScheme(result.Scheme)
	}
	if result.OriginalDestination.IsValid() && !sameDestination(&result, &request) {
		result.OriginalDestination = netip.AddrPort{}
	}
	return result
}

// Changes to DNS case or a trailing root label preserve the selected endpoint.
func sameDestination(a, b *httpreq.HTTPRequest) bool {
	return a.Port == b.Port && (a.Host == b.Host ||
		strings.EqualFold(strings.TrimSuffix(a.Host, "."), strings.TrimSuffix(b.Host, ".")))
}
