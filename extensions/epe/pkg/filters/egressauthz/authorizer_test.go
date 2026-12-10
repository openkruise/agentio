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
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/pkg/dns"
)

type authorizerFunc func(context.Context, *filter.Stream, []netip.AddrPort) ([]netip.AddrPort, error)

func TestProxyAuthorizationChecksOriginAndPinsProxy(t *testing.T) {
	address := netip.MustParseAddrPort("192.0.2.20:8080")
	origin := netip.MustParseAddrPort("203.0.113.10:443")
	client := dns.NewClient(
		dns.LookupFunc(func(_ context.Context, host string, _ dns.Family) (dns.LookupResult, error) {
			switch host {
			case "origin.example":
				return dns.LookupResult{Addresses: []netip.Addr{origin.Addr()}}, nil
			case "proxy.example":
				return dns.LookupResult{Addresses: []netip.Addr{address.Addr()}}, nil
			default:
				return dns.LookupResult{}, fmt.Errorf("unexpected DNS lookup for %q", host)
			}
		}),
		0,
	)
	a := NewAggregate(client)
	override := netip.MustParseAddrPort("10.0.0.1:8443")
	stream := &filter.Stream{
		RequestContext: filter.RequestContext{
			Request: httpreq.HTTPRequest{Scheme: "https", Host: "origin.example", Port: 443, Method: "GET"},
		},
		StreamRuntime: filter.StreamRuntime{
			Proxy:    &filter.ProxySelection{URL: "http://proxy.example:8080"},
			Upstream: &filter.UpstreamTarget{Address: &override},
		},
	}
	stream.Policies.DestinationAuthorizer = authorizerFunc(
		func(_ context.Context, _ *filter.Stream, candidates []netip.AddrPort) ([]netip.AddrPort, error) {
			if !slices.Equal(candidates, []netip.AddrPort{origin}) {
				t.Fatalf("authorized %v instead of %v", candidates, origin)
			}
			return candidates, nil
		},
	)
	target, reply, err := a.Authorize(t.Context(), stream)
	if err != nil || reply != nil || target == nil || *target.Address != address {
		t.Fatalf("proxy not pinned: %v %v %v", target, reply, err)
	}
	stream.Policies.DestinationAuthorizer = authorizerFunc(
		func(context.Context, *filter.Stream, []netip.AddrPort) ([]netip.AddrPort, error) {
			return nil, nil
		},
	)
	target, reply, err = a.Authorize(t.Context(), stream)
	if err != nil || reply == nil || reply.Status != 403 || target != nil {
		t.Fatalf("denied origin accepted: %v %v %v", target, reply, err)
	}
}

func TestCandidatesSkipRequestPolicyAndFinalAuthorizationInvokesItOnce(t *testing.T) {
	private := netip.MustParseAddrPort("10.1.2.3:443")
	public := netip.MustParseAddrPort("203.0.113.8:443")
	loadErr := errors.New("policy unavailable")
	for _, outcome := range []string{"allow", "deny", "error"} {
		t.Run(outcome, func(t *testing.T) {
			client := dns.NewClient(dns.LookupFunc(func(context.Context, string, dns.Family) (dns.LookupResult, error) {
				return dns.LookupResult{Addresses: []netip.Addr{private.Addr(), public.Addr()}}, nil
			}), 0)
			calls := 0
			stream := &filter.Stream{
				RequestContext: filter.RequestContext{
					Request: httpreq.HTTPRequest{Host: "mixed.example", Port: 443},
					Policies: filter.PolicySnapshot{
						DestinationAuthorizer: authorizerFunc(
							func(_ context.Context, _ *filter.Stream, candidates []netip.AddrPort) ([]netip.AddrPort, error) {
								calls++
								if !slices.Equal(candidates, []netip.AddrPort{private, public}) {
									t.Fatalf(
										"request policy candidates=%v, want both addresses",
										candidates,
									)
								}
								if outcome == "error" {
									return nil, loadErr
								}
								if outcome == "deny" {
									return nil, nil
								}
								return candidates[1:], nil
							},
						),
					},
				},
				StreamRuntime: filter.StreamRuntime{Info: filter.NewStreamInfo()},
			}
			a := NewAggregate(client)
			candidates, err := a.Candidates(t.Context(), stream)
			if err != nil || calls != 0 {
				t.Fatalf("candidates invoked request policy: calls=%d err=%v", calls, err)
			}
			if !slices.Equal(candidates, []netip.AddrPort{private, public}) {
				t.Fatalf("DNS candidates changed before policy evaluation: %v", candidates)
			}

			target, reply, err := a.Authorize(t.Context(), stream)
			wantCalls := 1
			if calls != wantCalls {
				t.Fatalf("request policy calls=%d, want %d", calls, wantCalls)
			}
			switch outcome {
			case "allow":
				if err != nil || reply != nil || target == nil || *target.Address != public {
					t.Fatalf("target=%v reply=%v err=%v", target, reply, err)
				}
			case "deny":
				if err != nil || target != nil || reply == nil || reply.Status != 403 {
					t.Fatalf("target=%v reply=%v err=%v", target, reply, err)
				}
			case "error":
				if !errors.Is(err, loadErr) || target != nil || reply != nil ||
					stream.Info.Authorization.Reason != filter.AuthorizationReasonPolicyLoadFailed {
					t.Fatalf("target=%v reply=%v err=%v audit=%+v", target, reply, err, stream.Info.Authorization)
				}
			}
		})
	}
}

func (f authorizerFunc) Authorize(
	ctx context.Context,
	stream *filter.Stream,
	candidates []netip.AddrPort,
) ([]netip.AddrPort, error) {
	return f(ctx, stream, candidates)
}
