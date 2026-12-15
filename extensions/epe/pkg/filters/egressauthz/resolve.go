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

package egressauthz

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/pkg/dns"
)

// The forward proxy resolves and connects to the origin. Validate the authority
// without assuming that a local DNS answer describes that connection.
func validateProxyOrigin(req *httpreq.HTTPRequest) error {
	if (req.Scheme != "http" && req.Scheme != "https") || req.Port <= 0 || req.Port > 65535 {
		return fmt.Errorf("unsupported proxy request")
	}
	ip, err := netip.ParseAddr(req.Host)
	if err != nil {
		return dns.ValidateHost(req.Host)
	}
	if ip.Zone() != "" {
		return fmt.Errorf("scoped upstream address is not supported")
	}
	return nil
}

// resolveDNS resolves hostnames as IPv4-only to match the gateway's V4_ONLY
// DNS cache. IPv4 and IPv6 literals remain direct authorization candidates.
// Authorization and target selection happen together in Aggregate.Authorize.
func resolveDNS(
	ctx context.Context,
	client *dns.Client,
	stream *filter.Stream,
) ([]netip.Addr, error) {
	if client == nil {
		return nil, fmt.Errorf("DNS client is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if stream == nil {
		return nil, fmt.Errorf("request stream is required")
	}
	request := stream.Request
	if request.Port <= 0 || request.Port > 65535 {
		return nil, fmt.Errorf("invalid request port: %d", request.Port)
	}
	ip, err := netip.ParseAddr(request.Host)
	if err == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" {
			return nil, fmt.Errorf("scoped upstream address is not supported")
		}
	} else {
		result, err := client.Resolve(ctx, request.Host, dns.IPv4Only)
		if err != nil {
			return nil, err
		}
		return result.Addresses, nil
	}
	return []netip.Addr{ip}, nil
}
