// Copyright Istio Authors
// Modifications Copyright 2026 The Kruise Authors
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

package nftables

import (
	"fmt"
	"os"

	"github.com/openkruise/agentio/pkg/proxyinit/config"
	"github.com/openkruise/agentio/pkg/proxyinit/nftables/builder"
	"github.com/openkruise/agentio/pkg/proxyinit/nftables/capture"
)

// ProgramNftables installs native nftables REDIRECT rules.
func ProgramNftables(cfg *config.Config) error {
	if cfg.SkipRuleApply {
		return nil
	}
	// nft resolves socket cgroupv2 paths relative to /sys/fs/cgroup, even on
	// hybrid hosts where the v2 hierarchy is mounted elsewhere.
	if !cfg.CleanupOnly && cfg.UsesCgroupPath() {
		if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
			return fmt.Errorf("native nftables path selectors require cgroup v2 at /sys/fs/cgroup: %w", err)
		}
	}
	configurator, err := capture.NewNftablesConfigurator(cfg, nil)
	if err != nil {
		return err
	}
	rules, err := configurator.Run()
	if err != nil {
		return err
	}
	builder.LogNftRules(rules)
	return nil
}
