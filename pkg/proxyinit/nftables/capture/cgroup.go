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

package capture

import (
	"fmt"
	"strings"

	"github.com/openkruise/agentio/pkg/proxyinit/config"
	"github.com/openkruise/agentio/pkg/proxyinit/nftables/constants"
)

const directDNSChain = "agentio-direct-dns"

func (cfg *NftablesConfigurator) applyCgroupFilter(filter config.CgroupFilter, redirectDNS, captureAllDNS bool) {
	b := cfg.ruleBuilder
	gate := func(table, chain, bypass string) {
		selected := chain + "-capture"
		for i, r := range b.Rules[table] {
			if r.Chain == chain {
				b.Rules[table][i].Chain = selected
			}
		}
		filter.Dispatch(func(s *config.CgroupSelector, capture bool) {
			var args []string
			if s != nil {
				if s.Path != "" {
					level := strings.Count(s.Path, "/") + 1
					if s.Path == "/" {
						level = 0
					}
					args = []string{fmt.Sprintf("socket cgroupv2 level %d %q", level, s.Path)}
				} else {
					args = []string{fmt.Sprintf("meta cgroup %d", s.ClassID)}
				}
			}
			target := bypass
			if capture {
				target = selected
			}
			args = append(args, constants.Counter)
			if target != "return" {
				args = append(args, "goto")
			}
			b.AppendRule(chain, table, append(args, target)...)
		})
	}
	gate(constants.AgentioProxyNatTable, constants.AgentioOutputChain, "return")
	if cfg.cfg.RejectNonTCP {
		gate(constants.AgentioProxyNatTable, constants.AgentioOutputDNSChain, "return")
		gate(constants.AgentioProxyFilterTable, constants.AgentioOutputChain, "return")
	}
	if redirectDNS {
		const table = constants.AgentioProxyRawTable
		gate(table, constants.AgentioOutputDNSChain, directDNSChain)
		if captureAllDNS {
			b.AppendRule(directDNSChain, table, "udp dport 53", constants.Counter, "ct zone set 1")
		} else {
			for _, server := range cfg.cfg.DNSServersV4 {
				b.AppendRule(
					directDNSChain,
					table,
					"udp dport 53 ip daddr",
					server+"/32",
					constants.Counter,
					"ct zone set 1",
				)
			}
			for _, server := range cfg.cfg.DNSServersV6 {
				b.AppendV6RuleIfSupported(
					directDNSChain,
					table,
					"udp dport 53 ip6 daddr",
					server+"/128",
					constants.Counter,
					"ct zone set 1",
				)
			}
		}
		b.AppendRule(
			directDNSChain,
			table,
			"udp sport",
			constants.AgentioAgentDNSListenerPort,
			constants.Counter,
			"ct zone set 2",
		)
	}
}
