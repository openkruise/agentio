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

// Package egressauthz authorizes resolved destinations and pins the selected
// upstream address so the proxy can connect to the address that was authorized.
package egressauthz

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// Aggregate resolves targets for ordered SecurityProfile TCP rules and final selection.
type Aggregate struct {
	client *dns.Client
}

// NewAggregate creates the destination resolver shared by TCP rule checkpoints.
func NewAggregate(client *dns.Client) *Aggregate {
	return &Aggregate{client: client}
}

// Authorize applies the request-bound policy and pins a surviving address. Selection is random within the first
// surviving candidate's address family; explicit and original targets stay fixed.
func (a *Aggregate) Authorize(
	ctx context.Context,
	stream *filter.Stream,
) (*filter.UpstreamTarget, *filter.Reply, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if stream == nil {
		return nil, nil, fmt.Errorf("request stream is required")
	}
	if stream.Proxy != nil && ((stream.Request.Scheme != "http" && stream.Request.Scheme != "https") ||
		strings.EqualFold(stream.Request.Method, "CONNECT")) {
		return nil, nil, fmt.Errorf("unsupported proxy request")
	}
	candidates, err := a.Candidates(ctx, stream)
	if err != nil {
		return nil, nil, err
	}
	if len(candidates) == 0 {
		return denied()
	}
	if authorizer := stream.Policies.DestinationAuthorizer; authorizer != nil {
		candidates, err = authorizer.Authorize(ctx, stream, candidates)
		if err != nil {
			stream.Info.RecordAuthorization(
				filter.AuthorizationDecision{Action: "error", Reason: filter.AuthorizationReasonPolicyLoadFailed},
			)
			return nil, nil, err
		}
		if len(candidates) == 0 {
			return denied()
		}
	}
	// Prefer a stable proxy endpoint while DNS and authorization results are unchanged.
	selected := candidates[0]
	if stream.Proxy == nil {
		selected = selectRandomCandidate(candidates)
	}
	stream.Info.RecordAuthorizedDestination(selected)
	if stream.Proxy == nil && stream.Upstream != nil {
		return stream.Upstream, nil, nil
	}
	return &filter.UpstreamTarget{Address: &selected}, nil, nil
}

// Candidates resolves the current target without invoking the request-bound policy.
func (a *Aggregate) Candidates(ctx context.Context, stream *filter.Stream) ([]netip.AddrPort, error) {
	return resolveCandidates(ctx, a.client, stream)
}

// SelectCandidate selects an address after authorization has removed denied candidates.
func SelectCandidate(candidates []netip.AddrPort) netip.AddrPort {
	return selectRandomCandidate(candidates)
}

// selectRandomCandidate selects uniformly within the first candidate's address
// family. The caller supplies a non-empty list of authorized candidates.
func selectRandomCandidate(candidates []netip.AddrPort) netip.AddrPort {
	selected := candidates[0]
	// Reservoir sampling gives each allowed candidate in the preferred family
	// equal probability without reordering or copying the candidate list.
	count := 1
	for _, candidate := range candidates[1:] {
		if candidate.Addr().Is4() != selected.Addr().Is4() {
			continue
		}
		count++
		if rand.IntN(count) == 0 {
			selected = candidate
		}
	}
	return selected
}

// Explicit routes and an original destination found in DNS are fixed targets:
// expose only that candidate so denial cannot fall back to another address.
func resolveCandidates(
	ctx context.Context,
	client *dns.Client,
	stream *filter.Stream,
) ([]netip.AddrPort, error) {
	if stream.Proxy != nil {
		endpoint, err := upstreamproxy.Parse(stream.Proxy.URL)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(endpoint.Port(), 10, 16)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(endpoint.Hostname()); err == nil {
			return []netip.AddrPort{netip.AddrPortFrom(ip.Unmap(), uint16(port))}, nil
		}
		if client == nil {
			return nil, fmt.Errorf("DNS client is required to resolve the upstream proxy")
		}
		result, err := client.Resolve(ctx, endpoint.Hostname(), dns.DualStack)
		if err != nil {
			stream.Info.RecordAuthorization(filter.AuthorizationDecision{
				Action: "error",
				Reason: filter.AuthorizationReasonResolutionFailed,
			})
			return nil, fmt.Errorf("resolve upstream proxy: %w", err)
		}
		candidates := make([]netip.AddrPort, 0, len(result.Addresses))
		for _, ip := range result.Addresses {
			candidates = append(candidates, netip.AddrPortFrom(ip, uint16(port)))
		}
		return candidates, nil
	}
	if stream.Upstream != nil {
		if err := (&filter.RouteMutation{Upstream: stream.Upstream}).Validate(); err != nil {
			return nil, fmt.Errorf("egressauthz upstream: %w", err)
		}
		return []netip.AddrPort{*stream.Upstream.Address}, nil
	}
	addresses, err := resolveDNS(ctx, client, stream)
	if err != nil {
		stream.Info.RecordAuthorization(filter.AuthorizationDecision{
			Action: "error",
			Reason: filter.AuthorizationReasonResolutionFailed,
		})
		return nil, fmt.Errorf("egressauthz: %w", err)
	}
	original := stream.Request.OriginalDestination
	if original.IsValid() && slices.Contains(addresses, original.Addr().Unmap()) {
		return []netip.AddrPort{netip.AddrPortFrom(original.Addr().Unmap(), uint16(stream.Request.Port))}, nil
	}
	candidates := make([]netip.AddrPort, 0, len(addresses))
	for _, ip := range addresses {
		candidates = append(candidates, netip.AddrPortFrom(ip, uint16(stream.Request.Port)))
	}
	return candidates, nil
}

func denied() (*filter.UpstreamTarget, *filter.Reply, error) {
	return nil, &egressDeniedReply, nil
}
