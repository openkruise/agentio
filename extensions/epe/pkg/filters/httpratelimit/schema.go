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

// A projected rule owns one limiter across all request filters. Keep it
// behind a factory so profile comparisons never traverse live bucket state.
type filterFactory func() *requestFilter

func parse(raw json.RawMessage, maxBuckets int) (filterFactory, error) {
	s := spec{Per: "1s"}
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if s.Requests <= 0 {
		return nil, fmt.Errorf("requests must be positive")
	}
	per, err := time.ParseDuration(s.Per)
	if err != nil {
		return nil, fmt.Errorf("per: %w", err)
	}
	if per <= 0 {
		return nil, fmt.Errorf("per must be positive")
	}
	burst := s.Requests
	if s.Burst != nil {
		burst = *s.Burst
		if burst <= 0 {
			return nil, fmt.Errorf("burst must be positive")
		}
	}

	l := newLimiter(s.Shared, rate.Limit(float64(s.Requests)/per.Seconds()), int(burst), maxBuckets)
	return func() *requestFilter {
		return &requestFilter{limiter: l, dryRun: s.DryRun}
	}, nil
}

// Definition registers the request-header filter. Zero selects DefaultMaxBucketsPerRule.
func Definition(maxBuckets int) filter.Definition {
	if maxBuckets == 0 {
		maxBuckets = DefaultMaxBucketsPerRule
	}
	return filter.Define(filter.Descriptor[filterFactory]{
		Name:   FilterName,
		Phases: filter.PhaseRequestHeaders,
		New: func(rule filter.RuleConfig[filterFactory]) filter.Filter {
			return rule.Cfg()
		},
	}, func(raw json.RawMessage) (filterFactory, error) {
		return parse(raw, maxBuckets)
	})
}
