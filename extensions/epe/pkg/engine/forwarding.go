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

package engine

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	log "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// finalizeForwarding projects the effective authority and route onto a read-only
// view. The result owns the folded route and carries the decision across buffering.
func (p *RequestPipeline) finalizeForwarding(
	ctx context.Context,
	stream *filter.Stream,
	result *RequestHeadersResult,
) *filter.Reply {
	effective := stream.AuthorizationView(result.HeaderOps, result.Route)
	target, reply, err := p.Authorize(ctx, effective)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return authorizationFailure(ctx, stream, err)
	}
	if reply != nil {
		return reply
	}
	if effective.Proxy != nil {
		proxy := *effective.Proxy
		proxy.OriginAuthority = proxyOrigin(effective)
		result.Route = &filter.RouteMutation{Proxy: &proxy, ClearCache: true}
	} else if target != nil {
		if !result.Route.HasTarget() {
			result.AuthorizationPin = true
		}
		if result.Route == nil {
			result.Route = &filter.RouteMutation{}
		}
		result.Route.Upstream = target
	}
	return nil
}

// Preserve the HTTP wire authority when its default port was implicit.
func proxyOrigin(effective *filter.Stream) string {
	host := strings.ToLower(strings.TrimSuffix(effective.Request.Host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	if effective.Request.Scheme == "http" && effective.Request.Port == 80 {
		wire := effective.Request.Headers.Last(":authority")
		if wire == "" {
			wire = effective.Request.Headers.Last("host")
		}
		if wire != "" && (!strings.Contains(wire, ":") || strings.HasSuffix(wire, "]")) {
			return wire
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(int(effective.Request.Port)))
}

// Both checkpoints and final authorization report failures as local replies.
func authorizationFailure(ctx context.Context, stream *filter.Stream, err error) *filter.Reply {
	log.FromContext(ctx).Error(err, "request authorization failed")
	if info := stream.Info; info != nil {
		info.Error = err.Error()
		if info.Authorization == nil || info.Authorization.Action != "error" {
			info.RecordAuthorization(filter.AuthorizationDecision{
				Action: "error",
				Reason: filter.AuthorizationReasonFailed,
			})
		}
	}
	return &filter.Reply{Status: 500, Details: "epe_request_authorization_failed"}
}
