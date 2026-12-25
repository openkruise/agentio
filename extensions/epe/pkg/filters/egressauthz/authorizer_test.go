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
	"net/netip"
	"slices"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

type authorizerFunc func(context.Context, *filter.Stream, []netip.AddrPort) ([]netip.AddrPort, error)

func TestProxyWithoutTCPStillValidatesOrigin(t *testing.T) {
	a := NewAggregate(nil)
	for _, host := range []string{"", "bad/name", "fe80::1%lo0", "999.999.999.999"} {
		stream := &filter.Stream{
			RequestContext: filter.RequestContext{
				Request: httpreq.HTTPRequest{Scheme: "https", Host: host, Port: 443},
			},
			StreamRuntime: filter.StreamRuntime{
				Proxy: &filter.ProxySelection{Endpoint: upstreamproxy.Endpoint{Host: "proxy.example", Port: 8080}},
			},
		}
		if _, _, err := a.Authorize(t.Context(), stream); err == nil {
			t.Errorf("accepted invalid origin %q", host)
		}
	}
}

func TestTrustedProxySkipsFinalDestinationAuthorization(t *testing.T) {
	stream := &filter.Stream{
		RequestContext: filter.RequestContext{
			Request: httpreq.HTTPRequest{Scheme: "https", Host: "origin.invalid", Port: 443},
			Policies: filter.PolicySnapshot{
				DestinationAuthorizer: authorizerFunc(
					func(context.Context, *filter.Stream, []netip.AddrPort) ([]netip.AddrPort, error) {
						t.Fatal("unexpected TCP authorization for a configured proxy")
						return nil, nil
					},
				),
			},
		},
		StreamRuntime: filter.StreamRuntime{
			Proxy: &filter.ProxySelection{Endpoint: upstreamproxy.Endpoint{Host: "192.0.2.20", Port: 8080}},
		},
	}
	target, reply, err := NewAggregate(nil).Authorize(t.Context(), stream)
	if err != nil || reply != nil || target != nil {
		t.Fatalf("trusted proxy: target=%v reply=%v err=%v", target, reply, err)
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
	resolver filter.DestinationResolver,
) ([]netip.AddrPort, error) {
	candidates, err := resolver.Candidates(ctx, stream)
	if err != nil {
		return nil, err
	}
	return f(ctx, stream, candidates)
}

func TestRouteAuthorizesAllAddressesOfSelectedHost(t *testing.T) {
	original := netip.MustParseAddrPort("192.0.2.1:443")
	other := netip.MustParseAddrPort("192.0.2.2:8443")
	client := dns.NewClient(nil, 0)
	if err := client.SetRecord("gateway.internal", []netip.Addr{original.Addr(), other.Addr()}); err != nil {
		t.Fatal(err)
	}
	aggregate := NewAggregate(client)
	stream := &filter.Stream{
		RequestContext: filter.RequestContext{Request: httpreq.HTTPRequest{
			Host:                "origin.example",
			Port:                443,
			OriginalDestination: original,
		}},
		StreamRuntime: filter.StreamRuntime{Upstream: &filter.UpstreamTarget{Address: &original}},
	}
	view := stream.AuthorizationView(nil, &filter.RouteMutation{
		Selection: &filter.RouteSelection{
			Destination: filter.RouteDestination{Host: "gateway.internal", Port: 8443},
			Weight:      20,
		},
	})
	for _, deny := range []bool{false, true} {
		view.Policies.DestinationAuthorizer = authorizerFunc(
			func(_ context.Context, st *filter.Stream, candidates []netip.AddrPort) ([]netip.AddrPort, error) {
				want := []netip.AddrPort{netip.AddrPortFrom(original.Addr(), 8443), other}
				if !slices.Equal(candidates, want) || st.Request.Host != "origin.example" {
					t.Fatalf("host=%s candidates=%v, want original host and %v", st.Request.Host, candidates, want)
				}
				if deny {
					return nil, nil
				}
				return candidates[1:], nil
			},
		)
		target, reply, err := aggregate.Authorize(t.Context(), view)
		if err != nil {
			t.Fatal(err)
		}
		if deny {
			if target != nil || reply == nil || reply.Status != 403 {
				t.Fatalf("expected denial without fallback, got %v, %v", target, reply)
			}
		} else if reply != nil || target == nil || *target.Address != other {
			t.Fatalf("expected %v, got %v, %v", other, target, reply)
		}
	}
}
