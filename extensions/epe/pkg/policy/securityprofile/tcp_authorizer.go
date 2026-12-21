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

package securityprofile

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
)

// tcpAuthorizer owns the remaining candidates for one request. A checkpoint
// removes denied addresses before the next profile sees them.
type tcpAuthorizer struct {
	host       string
	port       int32
	candidates []netip.AddrPort
}

// Authorize reuses the filtered addresses on ordinary fallthrough and bypass.
// A policy-selected replacement destination starts with its own candidates.
func (a *tcpAuthorizer) Authorize(
	ctx context.Context,
	stream *filter.Stream,
	resolver filter.DestinationResolver,
) ([]netip.AddrPort, error) {
	if stream.Upstream != nil {
		// The engine copies the pinned target when folding route mutations.
		if addr := stream.Upstream.Address; addr != nil && len(a.candidates) == 1 && *addr == a.candidates[0] {
			return a.candidates, nil
		}
	} else if a.candidates != nil && a.host == stream.Request.Host && a.port == stream.Request.Port {
		return a.candidates, nil
	}
	return resolver.Candidates(ctx, stream)
}

func (a *tcpAuthorizer) checkpoint(
	profile *Profile,
	targets *egressauthz.Aggregate,
) func(context.Context, *filter.Stream) (filter.Action, error) {
	return func(ctx context.Context, stream *filter.Stream) (filter.Action, error) {
		if targets == nil {
			return filter.Action{}, fmt.Errorf("TCP authorization requires a destination resolver")
		}
		candidates, err := a.Authorize(ctx, stream, targets)
		if err != nil {
			return filter.Action{}, err
		}
		a.host, a.port = stream.Request.Host, stream.Request.Port
		remaining := candidates[:0]
		var allowed []netip.AddrPort
		var deniedRule int
		for _, target := range candidates {
			allow, index := profile.MatchTCP(target)
			switch {
			case index < 0:
				remaining = append(remaining, target)
			case allow:
				allowed = append(allowed, target)
				stream.Info.RecordAuthorizationMatch(target, profile.ResourceName(), index)
			default:
				deniedRule = index
			}
		}
		if len(allowed) > 0 {
			selected := egressauthz.SelectCandidate(allowed)
			a.candidates = candidates[:1]
			a.candidates[0] = selected
			return filter.Bypass(
				filter.Mutation{Route: &filter.RouteMutation{Upstream: &filter.UpstreamTarget{Address: &selected}}},
			), nil
		}
		a.candidates = remaining
		if len(remaining) > 0 {
			return filter.Continue(), nil
		}
		stream.Info.RecordAuthorization(filter.AuthorizationDecision{
			Action:      "deny",
			Destination: candidates[len(candidates)-1].String(),
			Policy:      profile.ResourceName(),
			RuleIndex:   new(deniedRule),
			Reason:      filter.AuthorizationReasonPolicyDenied,
		})
		return filter.Stop(filter.Reply{Status: 403, Details: "epe_egress_denied"}), nil
	}
}
