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

package config

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// CgroupSelector identifies sockets by v1 net_cls.classid or v2 subtree.
type CgroupSelector struct {
	Path    string
	ClassID uint32
}

// CgroupFilter selects local sockets before applying the normal traffic policy.
type CgroupFilter struct {
	Include []CgroupSelector
	Exclude []CgroupSelector
}

var cgroupPathComponent = regexp.MustCompile(`^[a-zA-Z0-9._@:+-]+$`)

func parseCgroups(list string) ([]CgroupSelector, error) {
	if list == "" {
		return nil, nil
	}
	kind, values, ok := strings.Cut(strings.TrimSpace(list), ":")
	if !ok || (kind != "classid" && kind != "path") {
		return nil, fmt.Errorf("expected classid:ID[,ID...] or path:SUBTREE[,SUBTREE...], got %q", list)
	}
	var result []CgroupSelector
	seen := make(map[CgroupSelector]bool)
	for entry := range strings.SplitSeq(values, ",") {
		value := strings.TrimSpace(entry)
		var selector CgroupSelector
		switch kind {
		case "classid":
			base := 10
			if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
				base = 16
				value = value[2:]
			}
			id, err := strconv.ParseUint(value, base, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid cgroup classid %q: %w", entry, err)
			}
			selector.ClassID = uint32(id)
		case "path":
			if strings.HasPrefix(value, "classid:") || strings.HasPrefix(value, "path:") {
				return nil, fmt.Errorf("specify the cgroup type only once per list, got %q", entry)
			}
			for part := range strings.SplitSeq(value, "/") {
				if part == "." || part == ".." || !cgroupPathComponent.MatchString(part) {
					return nil, fmt.Errorf("invalid cgroup subtree %q: expected a relative path", value)
				}
			}
			selector.Path = value
		}
		if !seen[selector] {
			seen[selector] = true
			result = append(result, selector)
		}
	}
	return result, nil
}

func (c *Config) OutboundCgroups() (CgroupFilter, error) {
	include, err := parseCgroups(c.OutboundCgroupsInclude)
	if err != nil {
		return CgroupFilter{}, err
	}
	if c.OutboundCgroupsExclude == "path:/" && len(include) == 0 {
		return CgroupFilter{Exclude: []CgroupSelector{{Path: "/"}}}, nil
	}
	exclude, err := parseCgroups(c.OutboundCgroupsExclude)
	if err != nil {
		return CgroupFilter{}, err
	}
	if len(include) > 0 && len(exclude) > 0 && (include[0].Path == "") != (exclude[0].Path == "") {
		return CgroupFilter{}, fmt.Errorf("include and exclude outbound cgroups must use the same type")
	}
	return CgroupFilter{Include: include, Exclude: exclude}, nil
}

// The namespace root must be a non-host cgroup containing the installer.
// The runtime must additionally guarantee a private namespace per container.
func ValidateCgroupRoot() error {
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(membership)) != "0::/" {
		return fmt.Errorf("path:/ requires the installer at the root of a unified cgroup namespace")
	}
	// The real hierarchy root does not expose cgroup.type.
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.type"); err != nil {
		return fmt.Errorf("path:/ requires a non-host cgroup v2 root: %w", err)
	}
	// Both backends match the entire subtree. Reject a visibly shared root.
	entries, err := os.ReadDir("/sys/fs/cgroup")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return fmt.Errorf("path:/ would exempt child cgroup %q", entry.Name())
		}
	}
	return nil
}

func (f CgroupFilter) Enabled() bool {
	return len(f.Include)+len(f.Exclude) != 0
}

// Dispatch emits positive matches so socketless packets also take the configured default.
func (f CgroupFilter) Dispatch(rule func(*CgroupSelector, bool)) {
	for _, s := range f.Exclude {
		rule(&s, false)
	}
	for _, s := range f.Include {
		rule(&s, true)
	}
	rule(nil, len(f.Include) == 0)
}

func (c *Config) UsesCgroupPath() bool {
	return strings.HasPrefix(strings.TrimSpace(c.OutboundCgroupsInclude), "path:") ||
		strings.HasPrefix(strings.TrimSpace(c.OutboundCgroupsExclude), "path:")
}
