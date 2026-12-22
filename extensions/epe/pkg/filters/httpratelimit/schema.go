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

package httpratelimit

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/time/rate"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

type spec struct {
	Requests int32  `json:"requests"`
	Per      string `json:"per,omitempty"`
	Burst    *int32 `json:"burst,omitempty"`
	Shared   bool   `json:"shared,omitempty"`
	DryRun   bool   `json:"dryRun,omitempty"`
}

func parse(raw json.RawMessage) (config, error) {
	s := spec{Per: "1s"}
	if err := json.Unmarshal(raw, &s); err != nil {
		return config{}, err
	}
	if s.Requests <= 0 {
		return config{}, fmt.Errorf("requests must be positive")
	}
	per, err := time.ParseDuration(s.Per)
	if err != nil {
		return config{}, fmt.Errorf("per: %w", err)
	}
	if per <= 0 {
		return config{}, fmt.Errorf("per must be positive")
	}
	burst := s.Requests
	if s.Burst != nil {
		burst = *s.Burst
		if burst <= 0 {
			return config{}, fmt.Errorf("burst must be positive")
		}
	}

	cache, err := simplelru.NewLRU[string, *rate.Limiter](maxBuckets, nil)
	if err != nil {
		return config{}, err
	}
	b := &buckets{
		limit: rate.Limit(float64(s.Requests) / per.Seconds()),
		burst: int(burst),
		cache: cache,
	}
	return config{shared: s.Shared, dryRun: s.DryRun, take: b.take}, nil
}

// Definition registers the request-header filter and its payload parser.
func Definition() filter.Definition {
	return filter.Define(filter.Descriptor[config]{
		Name:   FilterName,
		Phases: filter.PhaseRequestHeaders,
		New: func(rule filter.RuleConfig[config]) filter.Filter {
			return &requestFilter{cfg: rule.Cfg}
		},
	}, parse)
}
