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

package route

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/pkg/dns"
)

// Config stores cumulative weights computed once at projection time.
type Config struct {
	destinations []destination
	total        uint64
}

type destination struct {
	target  filter.RouteDestination
	address netip.AddrPort
	end     uint64
}

func parse(raw json.RawMessage) (Config, error) {
	var spec struct {
		Destinations []struct {
			Host   string  `json:"host"`
			Port   uint16  `json:"port"`
			Weight *uint32 `json:"weight,omitempty"`
		} `json:"destinations"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return Config{}, err
	}
	var cfg Config
	for i, d := range spec.Destinations {
		if d.Port == 0 {
			return Config{}, fmt.Errorf("route.destinations[%d].port must be between 1 and 65535", i)
		}
		var address netip.AddrPort
		if ip, err := netip.ParseAddr(d.Host); err == nil {
			if ip.Zone() != "" {
				return Config{}, fmt.Errorf("route.destinations[%d].host must not include a zone", i)
			}
			address = netip.AddrPortFrom(ip.Unmap(), d.Port)
			d.Host = address.Addr().String()
		} else {
			if err := dns.ValidateHost(d.Host); err != nil {
				return Config{}, fmt.Errorf("route.destinations[%d].host: %w", i, err)
			}
			d.Host = strings.ToLower(strings.TrimSuffix(d.Host, "."))
		}
		weight := uint32(1)
		if d.Weight != nil {
			weight = *d.Weight
		}
		if weight == 0 {
			continue
		}
		cfg.total += uint64(weight)
		cfg.destinations = append(cfg.destinations, destination{
			target:  filter.RouteDestination{Host: d.Host, Port: d.Port},
			address: address,
			end:     cfg.total,
		})
	}
	if cfg.total == 0 {
		return Config{}, fmt.Errorf("route requires at least one destination with positive weight")
	}
	return cfg, nil
}

// pick maps a ticket in [0, total) to one destination.
func (c Config) pick(ticket uint64) destination {
	i := sort.Search(len(c.destinations), func(i int) bool { return ticket < c.destinations[i].end })
	return c.destinations[i]
}
