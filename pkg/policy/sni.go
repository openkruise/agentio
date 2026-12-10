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
	"slices"
	"strings"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	"istio.io/istio/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation"

	"google.golang.org/protobuf/proto"

	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// CompileSNIRules projects TLS and HTTPS-capable HTTP rules in source order.
// Sandbox-owned rules and shared SecurityProfiles use the same projection.
func CompileSNIRules(rules []agentsv1alpha1.SecurityRule) (*securityv1.SNIPolicy, error) {
	var result *securityv1.SNIPolicy
	for ruleIndex, rule := range rules {
		matches, action, proxy, err := compileSNIRule(ruleIndex, rule)
		if err != nil {
			return nil, err
		}
		for _, matched := range matches {
			if result == nil {
				result = &securityv1.SNIPolicy{}
			}
			appendOrMergeSNIRule(result, matched, action, proxy)
		}
	}
	return result, nil
}

// ValidateSNIRules checks rule shape for consumers such as EPE.
func ValidateSNIRules(rules []agentsv1alpha1.SecurityRule) error {
	_, err := CompileSNIRules(rules)
	return err
}

func compileSNIRule(
	ruleIndex int,
	rule agentsv1alpha1.SecurityRule,
) ([]*securityv1.SniMatch, securityv1.SniAction, *securityv1.ProxyAddress, error) {
	endpoint, err := parseProxyRule(rule)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("rules[%d]: %w", ruleIndex, err)
	}
	if err := ValidateTLSRule(rule); err != nil {
		return nil, 0, nil, fmt.Errorf("rules[%d]: %w", ruleIndex, err)
	}
	action, proxy := compileSNIRuleAction(rule, endpoint)
	matches, err := compileSNIRuleMatches(ruleIndex, rule)
	if err != nil {
		return nil, 0, nil, err
	}
	return matches, action, proxy, nil
}

func compileSNIRuleMatches(
	ruleIndex int,
	rule agentsv1alpha1.SecurityRule,
) ([]*securityv1.SniMatch, error) {
	var matches []*securityv1.SniMatch
	for matchIndex, match := range rule.Match {
		if rule.Actions.TLS == nil && !MayMatchHTTPS(match.Schemes) {
			continue
		}
		matched, err := compileSNIMatch(ruleIndex, matchIndex, match)
		if err != nil {
			return nil, err
		}
		if matched != nil {
			matches = append(matches, matched)
		}
	}
	return matches, nil
}

func compileSNIRuleAction(
	rule agentsv1alpha1.SecurityRule,
	endpoint upstreamproxy.Endpoint,
) (securityv1.SniAction, *securityv1.ProxyAddress) {
	if rule.Actions.TLS == nil {
		return securityv1.SniAction_SNI_ACTION_TLS_TERMINATION, nil
	}
	switch rule.Actions.TLS.Action {
	case agentsv1alpha1.TLSActionDeny:
		return securityv1.SniAction_SNI_ACTION_DENY, nil
	case agentsv1alpha1.TLSActionPassthrough:
		if rule.Actions.Proxy == nil {
			return securityv1.SniAction_SNI_ACTION_PASSTHROUGH, nil
		}
		return securityv1.SniAction_SNI_ACTION_PASSTHROUGH, &securityv1.ProxyAddress{
			Host:       endpoint.Host,
			Port:       uint32(endpoint.Port),
			RequireTls: endpoint.RequireTLS,
		}
	default:
		return securityv1.SniAction_SNI_ACTION_TLS_TERMINATION, nil
	}
}

func compileSNIMatch(ruleIndex, matchIndex int, match agentsv1alpha1.RuleMatch) (*securityv1.SniMatch, error) {
	seen := sets.New[string]()
	matched := &securityv1.SniMatch{}
	for domainIndex, domain := range match.Domains {
		normalized, err := NormalizeDomain(domain)
		if err != nil {
			return nil, fmt.Errorf("rules[%d].match[%d].domains[%d]: %w",
				ruleIndex, matchIndex, domainIndex, err)
		}
		if seen.Contains(normalized) {
			continue
		}
		seen.Insert(normalized)
		matched.Sni = append(matched.Sni, normalized)
	}
	for _, port := range match.Ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf(
				"rules[%d].match[%d]: invalid destination port %d",
				ruleIndex,
				matchIndex,
				port,
			)
		}
		matched.Ports = append(matched.Ports, uint32(port))
	}
	if len(matched.Sni) == 0 {
		return nil, nil
	}
	slices.Sort(matched.Ports)
	matched.Ports = slices.Compact(matched.Ports)
	return matched, nil
}

func appendOrMergeSNIRule(
	result *securityv1.SNIPolicy,
	matched *securityv1.SniMatch,
	action securityv1.SniAction,
	proxy *securityv1.ProxyAddress,
) {
	compiled := &securityv1.SniRule{Match: matched, Action: action}
	if proxy != nil {
		compiled.Proxy = &securityv1.SniRule_ProxyAddress{
			ProxyAddress: proxy,
		}
	}
	if n := len(result.Rules); n > 0 {
		last := result.Rules[n-1]
		if last.Action == action &&
			proto.Equal(last.GetProxyAddress(), proxy) &&
			slices.Equal(last.Match.Ports, matched.Ports) {
			for _, domain := range matched.Sni {
				if !slices.Contains(last.Match.Sni, domain) {
					last.Match.Sni = append(last.Match.Sni, domain)
				}
			}
			return
		}
	}
	result.Rules = append(result.Rules, compiled)
}

// ValidateTLSRule enforces the connection-only contract for CRDs and inline rules.
func ValidateTLSRule(rule agentsv1alpha1.SecurityRule) error {
	actions := rule.Actions
	switch {
	case actions.TLS == nil:
		return nil
	case actions.TLS.Action != agentsv1alpha1.TLSActionDeny && actions.TLS.Action != agentsv1alpha1.TLSActionPassthrough:
		return fmt.Errorf("invalid TLS action %q", actions.TLS.Action)
	case actions.Bypass, actions.Block != nil, actions.MCPToolPolicy != nil,
		actions.HeaderManipulation != nil, actions.HTTPCallout != nil,
		actions.TokenTransformation != nil, len(actions.Audit) > 0:
		return fmt.Errorf("TLS action cannot be combined with HTTP actions or rule audit")
	case actions.Proxy != nil && actions.TLS.Action != agentsv1alpha1.TLSActionPassthrough:
		return fmt.Errorf("TLS proxy requires Passthrough")
	case len(rule.Match) == 0:
		return fmt.Errorf("TLS rule requires a match")
	}
	for i, match := range rule.Match {
		if len(match.Domains) == 0 {
			return fmt.Errorf("match[%d]: TLS rule requires domains", i)
		}
		if len(match.Paths) > 0 || len(match.Methods) > 0 || len(match.Schemes) > 0 ||
			len(match.Headers) > 0 || len(match.QueryParams) > 0 {
			return fmt.Errorf("match[%d]: TLS rule only supports domains and ports", i)
		}
		for _, port := range match.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("match[%d]: invalid destination port %d", i, port)
			}
		}
	}
	return nil
}

// MayMatchHTTPS reports whether a rule's scheme constraint can match HTTPS.
func MayMatchHTTPS(schemes []string) bool {
	if len(schemes) == 0 {
		return true
	}
	for _, scheme := range schemes {
		if strings.EqualFold(scheme, "https") {
			return true
		}
	}
	return false
}

// NormalizeDomain validates the API's domain/wildcard syntax and canonicalizes it.
func NormalizeDomain(value string) (string, error) {
	normalized := strings.ToLower(strings.TrimSuffix(value, "."))
	if normalized == "" || strings.HasSuffix(normalized, ".") {
		return "", fmt.Errorf("invalid SNI value %q", value)
	}
	if normalized == "*" {
		return normalized, nil
	}
	if strings.Contains(normalized, "*") {
		rest, ok := strings.CutPrefix(normalized, "*.")
		if !ok || strings.Contains(rest, "*") || len(validation.IsDNS1123Subdomain(rest)) > 0 {
			return "", fmt.Errorf("wildcard must be the complete leftmost label in %q", value)
		}
		return normalized, nil
	}
	if problems := validation.IsDNS1123Subdomain(normalized); len(problems) > 0 {
		return "", fmt.Errorf("invalid DNS name %q: %s", value, strings.Join(problems, "; "))
	}
	return normalized, nil
}

// LegacySNIPolicy projects only the actions understood by old Workload/Sandbox clients.
func LegacySNIPolicy(native *securityv1.SNIPolicy) *extensionsv1.SniTrafficPolicy {
	if native == nil {
		return nil
	}
	result := &extensionsv1.SniTrafficPolicy{}
	for _, rule := range native.Rules {
		action := extensionsv1.SniAction(rule.Action)
		if rule.GetProxyAddress() != nil {
			action = extensionsv1.SniAction_SNI_ACTION_DENY
		}
		result.Rules = append(result.Rules, &extensionsv1.SniRule{
			Match:  &extensionsv1.SniMatch{Sni: rule.Match.Sni, Ports: rule.Match.Ports},
			Action: action,
		})
	}
	return result
}
