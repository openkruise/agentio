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
	"strconv"

	"github.com/openkruise/agentio/pkg/proxyinit/config"
	"github.com/openkruise/agentio/pkg/proxyinit/iptables/constants"
)

const directDNSChain = "AGENTIO_DIRECT_DNS"

func (cfg *IptablesConfigurator) applyCgroupFilter(filter config.CgroupFilter, redirectDNS, captureAllDNS bool) {
	b := cfg.ruleBuilder
	gate := func(table, chain, bypass string) {
		selected := chain + "_CAPTURE"
		b.MoveChainBody(table, chain, selected)
		filter.Dispatch(func(s *config.CgroupSelector, capture bool) {
			var args []string
			if s != nil {
				if s.Path != "" {
					args = []string{"-m", "cgroup", "--path", s.Path}
				} else {
					args = []string{"-m", "cgroup", "--cgroup", strconv.FormatUint(uint64(s.ClassID), 10)}
				}
			}
			target := bypass
			if capture {
				target = selected
			}
			if target == "RETURN" {
				args = append(args, "-j", target)
			} else {
				args = append(args, "-g", target)
			}
			b.AppendRule(chain, table, args...)
		})
	}
	gate("nat", constants.AGENTIOOUTPUT, "RETURN")
	if cfg.cfg.RejectNonTCP {
		gate("nat", constants.AGENTIOOUTPUTDNS, "RETURN")
		gate("filter", constants.AGENTIOOUTPUT, "RETURN")
	}
	if redirectDNS {
		gate("raw", constants.AGENTIOOUTPUTDNS, directDNSChain)
		// Direct queries need the same zone as replies arriving in PREROUTING.
		if captureAllDNS {
			b.AppendRule(directDNSChain, "raw", "-p", "udp", "--dport", "53", "-j", "CT", "--zone", "1")
		} else {
			for _, server := range cfg.cfg.DNSServersV4 {
				b.AppendRuleV4(
					directDNSChain,
					"raw",
					"-p",
					"udp",
					"--dport",
					"53",
					"-d",
					server+"/32",
					"-j",
					"CT",
					"--zone",
					"1",
				)
			}
			for _, server := range cfg.cfg.DNSServersV6 {
				b.AppendRuleV6(
					directDNSChain,
					"raw",
					"-p",
					"udp",
					"--dport",
					"53",
					"-d",
					server+"/128",
					"-j",
					"CT",
					"--zone",
					"1",
				)
			}
		}
		b.AppendRule(
			directDNSChain,
			"raw",
			"-p",
			"udp",
			"--sport",
			constants.AgentioAgentDNSListenerPort,
			"-j",
			"CT",
			"--zone",
			"2",
		)
	}
}
