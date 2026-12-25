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

package policy

import (
	"fmt"
	"net/netip"
	"slices"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/krt"
)

// CompileTCPRules validates and normalizes the inline gateway destination chain.
func CompileTCPRules(rules []agents.TCPRule) (*securityv1.TCPPolicy, error) {
	return compileTCPRules(rules, false)
}

// ValidateTCPRules checks names, actions, ports and destinations even when
// the configured targets currently resolve to no addresses.
func ValidateTCPRules(rules []agents.TCPRule) error {
	_, err := compileTCPRules(rules, true)
	return err
}

func compileTCPRules(rules []agents.TCPRule, shared bool) (*securityv1.TCPPolicy, error) {
	result, err := tcpPolicyFromRules(rules, shared)
	if err != nil {
		return nil, err
	}
	if err := NormalizeTCPPolicy(result); err != nil {
		return nil, err
	}
	return result, nil
}

func compileSharedTCPRules(
	ctx krt.HandlerContext, rules []agents.TCPRule, namespace string, inputs TrafficPolicyInputs,
) (*securityv1.TCPPolicy, error) {
	result, err := compileTCPRules(rules, true)
	if err != nil {
		return nil, err
	}
	var cache workloadPeerCache
	kept := result.Rules[:0]
	for i, rule := range result.Rules {
		matches := rule.Match[:0]
		for j, clause := range rule.Match {
			peers := tcpDestinationPeers(rules[i].Match[j])
			if len(peers) > 0 {
				for _, address := range resolvePeers(ctx, peers, namespace, inputs, &cache) {
					ip, _ := netip.AddrFromSlice(address.Address)
					prefix := netip.PrefixFrom(ip, int(address.Length)).Masked()
					clause.Cidrs = append(clause.Cidrs, prefix.String())
				}
				// An empty wire address list is a wildcard. Omit only this
				// alternative when none of its declared destinations resolve.
				if len(clause.Cidrs) == 0 {
					continue
				}
			}
			matches = append(matches, clause)
		}
		rule.Match = matches
		if len(matches) > 0 {
			kept = append(kept, rule)
		}
	}
	result.Rules = kept
	return result, nil
}

// Adapt the flat TCP match to the existing TrafficPolicy resolver. Literal
// CIDRs are already normalized on the wire clause and need no lookup.
func tcpDestinationPeers(match agents.TCPMatch) []agents.TrafficPolicyPeer {
	peers := make([]agents.TrafficPolicyPeer, 0, len(match.FQDNs)+len(match.Services)+len(match.Workloads))
	for _, host := range match.FQDNs {
		peers = append(peers, agents.TrafficPolicyPeer{FQDN: host})
	}
	for i := range match.Services {
		peers = append(peers, agents.TrafficPolicyPeer{Service: &match.Services[i]})
	}
	for i := range match.Workloads {
		peers = append(peers, agents.TrafficPolicyPeer{Workload: &match.Workloads[i]})
	}
	return peers
}

func tcpPolicyFromRules(rules []agents.TCPRule, shared bool) (*securityv1.TCPPolicy, error) {
	result := &securityv1.TCPPolicy{}
	for _, rule := range rules {
		out := &securityv1.TCPRule{Name: rule.Name}
		switch rule.Action {
		case agents.TCPActionAllow:
			out.Action = securityv1.TCPAction_TCP_ACTION_ALLOW
		case agents.TCPActionDeny:
			out.Action = securityv1.TCPAction_TCP_ACTION_DENY
		}
		for _, match := range rule.Match {
			if len(match.FQDNs)+len(match.Services)+len(match.Workloads) > 0 {
				if !shared {
					return nil, fmt.Errorf(
						"tcpRules %q: fqdns, services and workloads require a shared profile delivered via xDS",
						rule.Name,
					)
				}
				if err := validateTCPDestinations(match); err != nil {
					return nil, fmt.Errorf("tcpRules %q: %w", rule.Name, err)
				}
			}
			clause := &securityv1.TCPMatch{Cidrs: slices.Clone(match.CIDRs)}
			for _, port := range match.Ports {
				clause.Ports = append(clause.Ports, uint32(port))
			}
			out.Match = append(out.Match, clause)
		}
		result.Rules = append(result.Rules, out)
	}
	return result, nil
}

// NormalizeTCPPolicy validates an unpublished policy and canonicalizes its CIDRs.
func NormalizeTCPPolicy(value *securityv1.TCPPolicy) error {
	return normalizeTCPPolicy(value, nil)
}

func normalizeTCPPolicy(value *securityv1.TCPPolicy, prefixes []netip.Prefix) error {
	names := make(map[string]bool, len(value.GetRules()))
	for _, rule := range value.GetRules() {
		if rule.GetName() == "" || names[rule.GetName()] {
			return fmt.Errorf("tcpRules: empty or duplicate name %q", rule.GetName())
		}
		names[rule.Name] = true
		if rule.Action != securityv1.TCPAction_TCP_ACTION_ALLOW && rule.Action != securityv1.TCPAction_TCP_ACTION_DENY {
			return fmt.Errorf("tcpRules %q: invalid action %v", rule.Name, rule.Action)
		}
		if len(rule.Match) == 0 {
			return fmt.Errorf("tcpRules %q: match is required", rule.Name)
		}
		for _, match := range rule.Match {
			if match == nil {
				return fmt.Errorf("tcpRules %q: match is required", rule.Name)
			}
			for i, raw := range match.Cidrs {
				prefix, err := netip.ParsePrefix(raw)
				if err != nil {
					address, err := netip.ParseAddr(raw)
					if err != nil || address.Zone() != "" {
						return fmt.Errorf("tcpRules %q: invalid IP address or CIDR %q", rule.Name, raw)
					}
					prefix = netip.PrefixFrom(address, address.BitLen())
				}
				if prefix.Addr().Is4In6() {
					return fmt.Errorf("tcpRules %q: IPv4-mapped address or CIDR is unsupported %q", rule.Name, raw)
				}
				prefix = prefix.Masked()
				match.Cidrs[i] = prefix.String()
				if prefixes != nil {
					prefixes[0] = prefix
					prefixes = prefixes[1:]
				}
			}
			for _, port := range match.Ports {
				if port < 1 || port > 65535 {
					return fmt.Errorf("tcpRules %q: invalid port %d", rule.Name, port)
				}
			}
		}
	}
	return nil
}

// TCPMatcher owns an immutable policy and its prefixes in rule and clause order.
// Its zero value matches no rules.
type TCPMatcher struct {
	policy   *securityv1.TCPPolicy
	prefixes []netip.Prefix
}

// CompileTCPMatcher prepares the supplied SecurityProfile rules for repeated lookups.
func CompileTCPMatcher(rules []agents.TCPRule) (TCPMatcher, error) {
	tcp, err := tcpPolicyFromRules(rules, false)
	if err != nil {
		return TCPMatcher{}, err
	}
	return NewTCPMatcher(tcp)
}

// NewTCPMatcher takes ownership of tcp and normalizes it in place.
// Callers must not modify tcp or its rules after this call.
func NewTCPMatcher(tcp *securityv1.TCPPolicy) (TCPMatcher, error) {
	var count int
	for _, rule := range tcp.GetRules() {
		for _, match := range rule.GetMatch() {
			count += len(match.GetCidrs())
		}
	}
	m := TCPMatcher{policy: tcp, prefixes: make([]netip.Prefix, count)}
	if err := normalizeTCPPolicy(tcp, m.prefixes); err != nil {
		return TCPMatcher{}, err
	}
	return m, nil
}

// TCPRuleCount returns the number of rules in the compiled policy.
func (m TCPMatcher) TCPRuleCount() int {
	return len(m.policy.GetRules())
}

// MatchTCP returns the first matching rule, or index -1 to continue to later profiles.
func (m TCPMatcher) MatchTCP(target netip.AddrPort) (allowed bool, index int) {
	return matchTCPRules(m.policy.GetRules(), m.prefixes, target)
}

// MatchTCPRules evaluates normalized rules once. Repeated lookups should reuse a TCPMatcher.
func MatchTCPRules(rules []*securityv1.TCPRule, target netip.AddrPort) (allowed bool, index int) {
	return matchTCPRules(rules, nil, target)
}

func matchTCPRules(rules []*securityv1.TCPRule, prefixes []netip.Prefix, target netip.AddrPort) (bool, int) {
	addr := target.Addr().Unmap()
	offset := 0
	for i, rule := range rules {
		for _, match := range rule.Match {
			// Advance even when this clause is skipped by the port check.
			start := offset
			offset += len(match.Cidrs)
			if len(match.Ports) > 0 && !slices.Contains(match.Ports, uint32(target.Port())) {
				continue
			}
			if len(match.Cidrs) == 0 {
				return rule.Action == securityv1.TCPAction_TCP_ACTION_ALLOW, i
			}
			for j, cidr := range match.Cidrs {
				var prefix netip.Prefix
				if prefixes != nil {
					prefix = prefixes[start+j]
				} else {
					prefix = netip.MustParsePrefix(cidr)
				}
				if prefix.Contains(addr) {
					return rule.Action == securityv1.TCPAction_TCP_ACTION_ALLOW, i
				}
			}
		}
	}
	return true, -1
}
