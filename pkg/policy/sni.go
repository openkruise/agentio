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
	"strconv"
	"strings"

	securityv1 "github.com/openkruise/agentio/api/security/v1"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	"istio.io/istio/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation"

	"google.golang.org/protobuf/proto"

	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// CompileSNIRules projects TLS and HTTPS-capable HTTP rules in source order.
// Sandbox-owned rules and shared SecurityProfiles use the same projection.
func CompileSNIRules(rules []agentsv1alpha1.SecurityRule) (*extensionsv1.SniTrafficPolicy, error) {
	return compileSNIRules(rules, true)
}

// ValidateSNIRules preserves shape validation in HTTP-only consumers such as
// EPE. Only the control plane that publishes SNI rules needs rollout capability.
func ValidateSNIRules(rules []agentsv1alpha1.SecurityRule) error {
	_, err := compileSNIRules(rules, false)
	return err
}

func compileSNIRules(rules []agentsv1alpha1.SecurityRule, publish bool) (*extensionsv1.SniTrafficPolicy, error) {
	var result *extensionsv1.SniTrafficPolicy
	for ruleIndex, rule := range rules {
		matches, action, proxy, err := compileSNIRule(ruleIndex, rule, publish)
		if err != nil {
			return nil, err
		}
		for _, matched := range matches {
			if result == nil {
				result = &extensionsv1.SniTrafficPolicy{}
			}
			appendOrMergeSNIRule(result, matched, action, proxy)
		}
	}
	return result, nil
}

func compileSNIRule(
	ruleIndex int,
	rule agentsv1alpha1.SecurityRule,
	publish bool,
) ([]*extensionsv1.SniMatch, extensionsv1.SniAction, *extensionsv1.ProxyAddress, error) {
	if publish && rule.Actions.TLS != nil && rule.Actions.Proxy != nil && !features.EnableSNITrafficPolicy {
		return nil, 0, nil, fmt.Errorf("rules[%d]: SNI proxy requires enabled SNI traffic policy", ruleIndex)
	}
	if err := ValidateProxyRule(rule); err != nil {
		return nil, 0, nil, fmt.Errorf("rules[%d]: %w", ruleIndex, err)
	}
	if err := ValidateTLSRule(rule); err != nil {
		return nil, 0, nil, fmt.Errorf("rules[%d]: %w", ruleIndex, err)
	}
	action, proxy, err := compileSNIRuleAction(rule)
	if err != nil {
		return nil, 0, nil, err
	}
	matches, err := compileSNIRuleMatches(ruleIndex, rule, publish)
	if err != nil {
		return nil, 0, nil, err
	}
	return matches, action, proxy, nil
}

func compileSNIRuleMatches(
	ruleIndex int,
	rule agentsv1alpha1.SecurityRule,
	publish bool,
) ([]*extensionsv1.SniMatch, error) {
	httpProxy := rule.Actions.TLS == nil && rule.Actions.Proxy != nil
	if httpProxy && len(rule.Match) == 0 {
		if publish && !features.EnableSNITrafficPolicy {
			return nil, fmt.Errorf("rules[%d]: HTTPS proxy requires enabled SNI traffic policy", ruleIndex)
		}
		return []*extensionsv1.SniMatch{{Sni: []string{"*"}}}, nil
	}
	var matches []*extensionsv1.SniMatch
	for matchIndex, match := range rule.Match {
		if rule.Actions.TLS == nil && !MayMatchHTTPS(match.Schemes) {
			continue
		}
		if httpProxy {
			if publish && !features.EnableSNITrafficPolicy {
				return nil, fmt.Errorf("rules[%d]: HTTPS proxy requires enabled SNI traffic policy", ruleIndex)
			}
			if len(match.Domains) == 0 {
				match.Domains = []string{"*"}
			}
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
) (extensionsv1.SniAction, *extensionsv1.ProxyAddress, error) {
	if rule.Actions.TLS == nil {
		return extensionsv1.SniAction_SNI_ACTION_TLS_TERMINATION, nil, nil
	}
	switch rule.Actions.TLS.Action {
	case agentsv1alpha1.TLSActionDeny:
		return extensionsv1.SniAction_SNI_ACTION_DENY, nil, nil
	case agentsv1alpha1.TLSActionPassthrough:
		if rule.Actions.Proxy == nil {
			return extensionsv1.SniAction_SNI_ACTION_PASSTHROUGH, nil, nil
		}
		endpoint, err := upstreamproxy.Parse(rule.Actions.Proxy.URL)
		if err != nil {
			return extensionsv1.SniAction_SNI_ACTION_UNSPECIFIED, nil, err
		}
		port, err := strconv.ParseUint(endpoint.Port(), 10, 16)
		if err != nil {
			return extensionsv1.SniAction_SNI_ACTION_UNSPECIFIED, nil, err
		}
		proxy := &extensionsv1.ProxyAddress{
			Host:       endpoint.Hostname(),
			Port:       uint32(port),
			RequireTls: endpoint.Scheme == "https",
		}
		return extensionsv1.SniAction_SNI_ACTION_PASSTHROUGH, proxy, nil
	default:
		return extensionsv1.SniAction_SNI_ACTION_TLS_TERMINATION, nil, nil
	}
}

func compileSNIMatch(ruleIndex, matchIndex int, match agentsv1alpha1.RuleMatch) (*extensionsv1.SniMatch, error) {
	seen := sets.New[string]()
	matched := &extensionsv1.SniMatch{}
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
	result *extensionsv1.SniTrafficPolicy,
	matched *extensionsv1.SniMatch,
	action extensionsv1.SniAction,
	proxy *extensionsv1.ProxyAddress,
) {
	compiled := &extensionsv1.SniRule{Match: matched, Action: action}
	if proxy != nil {
		compiled.Proxy = &extensionsv1.SniRule_ProxyAddress{
			ProxyAddress: proto.Clone(proxy).(*extensionsv1.ProxyAddress),
		}
	}
	if n := len(result.Rules); n > 0 {
		last := result.Rules[n-1]
		// Compare the complete oneof, including its selected branch.
		if last.Action == action &&
			proto.Equal(
				&extensionsv1.SniRule{Proxy: last.Proxy},
				&extensionsv1.SniRule{Proxy: compiled.Proxy},
			) &&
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

// ProjectSNIPolicy adapts the legacy WDS projection to the SecurityProfile wire type.
func ProjectSNIPolicy(legacy *extensionsv1.SniTrafficPolicy) *securityv1.SNIPolicy {
	if legacy == nil {
		return nil
	}
	result := &securityv1.SNIPolicy{}
	for _, rule := range legacy.Rules {
		projected := &securityv1.SniRule{
			Match:  &securityv1.SniMatch{Sni: rule.Match.Sni, Ports: rule.Match.Ports},
			Action: securityv1.SniAction(rule.Action),
		}
		if proxy := rule.GetProxyAddress(); proxy != nil {
			projected.Proxy = &securityv1.SniRule_ProxyAddress{ProxyAddress: &securityv1.ProxyAddress{
				Host:       proxy.Host,
				Port:       proxy.Port,
				RequireTls: proxy.RequireTls,
			}}
		}
		result.Rules = append(result.Rules, projected)
	}
	return result
}
