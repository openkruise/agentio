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
	"strconv"
	"testing"
	"time"

	"github.com/go-logr/logr"
	log "sigs.k8s.io/controller-runtime/pkg/log"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/dns"
)

// BenchmarkTCPProfileMatch separates the cost of scanning CIDRs in one rule
// from walking the same addresses spread across ordered rules.
func BenchmarkTCPProfileMatch(b *testing.B) {
	for _, size := range []struct {
		rules   int
		perRule int
	}{
		{1, 1}, {1, 1_000}, {1_000, 1}, {1, 10_000}, {10_000, 1},
	} {
		rules := make([]*securityv1.TCPRule, size.rules)
		for i := range rules {
			cidrs := make([]string, size.perRule)
			for j := range cidrs {
				ip := i*size.perRule + j
				cidrs[j] = fmt.Sprintf("10.2.%d.%d/32", ip/256, ip%256)
			}
			rules[i] = &securityv1.TCPRule{
				Name:   strconv.Itoa(i),
				Action: securityv1.TCPAction_TCP_ACTION_DENY,
				Match:  []*securityv1.TCPMatch{{Cidrs: cidrs, Ports: []uint32{443}}},
			}
		}
		wire := &securityv1.SecurityProfile{
			Name:       "test",
			PolicyJson: []byte("{}"),
			TcpPolicy:  &securityv1.TCPPolicy{Rules: rules},
		}
		profile, err := FromXDS(wire, "", nil)
		if err != nil {
			b.Fatal(err)
		}
		name := fmt.Sprintf("rules=%d/cidrsPerRule=%d", size.rules, size.perRule)
		b.Run(name+"/load", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := FromXDS(wire, "", nil); err != nil {
					b.Fatal(err)
				}
			}
		})
		for _, tc := range []struct {
			name   string
			target string
			allow  bool
		}{
			{"miss", "192.0.2.1:443", true},
			{"first", "10.2.0.0:443", false},
		} {
			b.Run(name+"/"+tc.name, func(b *testing.B) {
				target := netip.MustParseAddrPort(tc.target)
				b.ReportAllocs()
				for b.Loop() {
					if allow, _ := profile.MatchTCP(target); allow != tc.allow {
						b.Fatal("unexpected TCP decision")
					}
				}
			})
		}
	}
}

// BenchmarkTCPPolicyRequest includes binding, ordered HTTP/TCP execution and
// final authorization. DNS is either a literal or a warmed in-memory cache.
func BenchmarkTCPPolicyRequest(b *testing.B) {
	log.SetLogger(logr.Discard())
	regs := claimAll(b, nil)
	for _, count := range []int{1, 4, 16} {
		for _, outcome := range []string{"fallthrough", "allow-last", "deny-first", "system-miss", "system-partial"} {
			for _, host := range []string{"203.0.113.8", "cached.example", "pool.example"} {
				if outcome == "system-partial" && host != "pool.example" {
					continue
				}
				b.Run("profiles="+strconv.Itoa(count)+"/"+outcome+"/"+host, func(b *testing.B) {
					system := outcome == "system-miss" || outcome == "system-partial"
					httpRules := 4
					if system {
						httpRules = 0
					}
					profiles := benchProfiles(b, regs, count, httpRules)
					want := engine.DispositionPassthrough
					for i, profile := range profiles {
						action := securityv1.TCPAction_TCP_ACTION_DENY
						cidrs := []string{"10.0.0.0/8"}
						if outcome == "allow-last" && i == count-1 {
							action = securityv1.TCPAction_TCP_ACTION_ALLOW
							cidrs[0] = "0.0.0.0/0"
							want = engine.DispositionBypassed
						} else if outcome == "deny-first" && i == 0 {
							cidrs[0] = "0.0.0.0/0"
							want = engine.DispositionBlocked
						} else if system && i == 0 {
							// The shared system profile is evaluated before all user profiles.
							cidrs = make([]string, 10_000)
							for j := range cidrs {
								cidrs[j] = fmt.Sprintf("10.2.%d.%d/32", j/256, j%256)
							}
							if outcome == "system-partial" {
								cidrs[0] = "203.0.113.10/32"
							}
						}
						profile.TCPMatcher = testTCPMatcher(b, &securityv1.TCPRule{
							Name:   "deny-private",
							Action: action,
							Match:  []*securityv1.TCPMatch{{Cidrs: cidrs}},
						})
					}
					addresses := []netip.Addr{netip.MustParseAddr("203.0.113.8")}
					if host == "pool.example" {
						addresses = append(addresses,
							netip.MustParseAddr("203.0.113.9"),
							netip.MustParseAddr("203.0.113.10"),
						)
					}
					client := dns.NewClient(
						dns.LookupFunc(func(context.Context, string, dns.Family) (dns.LookupResult, error) {
							return dns.LookupResult{Addresses: addresses, TTL: time.Hour}, nil
						}),
						0,
					)
					targets := egressauthz.NewAggregate(client)
					resolve := NewResolver(benchStore{profiles: profiles}, regs, nil, targets)
					e := engine.NewEngine(regs, 0)
					req := testRequest(host)
					req.Port = 443
					ctx := b.Context()
					if _, err := netip.ParseAddr(host); err != nil {
						if _, err := client.Resolve(ctx, host, dns.IPv4Only); err != nil {
							b.Fatal(err)
						}
					}
					b.ReportAllocs()
					b.ResetTimer()
					for range b.N {
						res, err := resolve(ctx, subject.Subject{}, req)
						if err != nil {
							b.Fatal(err)
						}
						stream := &filter.Stream{
							RequestContext: filter.RequestContext{
								Request:  *req,
								Policies: filter.PolicySnapshot{DestinationAuthorizer: res.DestinationAuthorizer},
							},
							StreamRuntime: filter.StreamRuntime{Info: filter.NewStreamInfo()},
						}
						result, err := e.EvalRequestHeaders(ctx, stream, res.Units)
						if err != nil || result.Disposition != want {
							b.Fatalf("evaluation: disposition=%v want=%v err=%v", result.Disposition, want, err)
						}
						if result.Disposition == engine.DispositionBlocked {
							continue
						}
						if result.Route != nil {
							stream.Upstream = result.Route.Upstream
						}
						target, reply, err := targets.Authorize(ctx, stream)
						if err != nil || reply != nil || target == nil {
							b.Fatalf("authorization: target=%v reply=%v err=%v", target, reply, err)
						}
						benchSink = target
					}
				})
			}
		}
	}
}

func BenchmarkResolverNoMatch(b *testing.B) {
	regs := claimAll(b, nil)
	for _, count := range []int{1, 4, 16} {
		b.Run("profiles="+strconv.Itoa(count), func(b *testing.B) {
			resolve := NewResolver(benchStore{profiles: benchMissProfiles(b, regs, count, 8)}, regs, nil, nil)
			req := testRequest("api.example.com")
			req.Headers = make(map[string][]string, 16)
			for i := range 16 {
				req.Headers["x-test-"+strconv.Itoa(i)] = []string{"value"}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				res, err := resolve(b.Context(), subject.Subject{}, req)
				if err != nil {
					b.Fatal(err)
				}
				benchSink = res
			}
		})
	}
}
