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

// Package httpratelimit enforces a local token bucket per caller or across all
// callers matched by a rule. Each admitted request costs one token.
package httpratelimit

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/metrics"
)

// FilterName identifies the filter in policy payloads and telemetry.
const FilterName = "httpratelimit"

var wouldBlock = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "epe_http_rate_limit_would_block_total",
	Help: "Requests exceeding a dry-run rate limit.",
})

func init() {
	metrics.Registry.MustRegister(wouldBlock)
}

type requestFilter struct {
	filter.PassThrough
	limiter limiter
	dryRun  bool
}

func (f *requestFilter) OnRequestHeaders(_ context.Context, s *filter.Stream) (filter.Action, error) {
	retry, err := f.limiter.take(&s.Caller.Subject)
	if err != nil {
		switch {
		case errors.Is(err, errMissingIdentity):
			return f.failure(http.StatusForbidden, "rate_limit_missing_identity"), nil
		case errors.Is(err, errCapacity):
			return f.failure(http.StatusServiceUnavailable, "rate_limit_capacity_exhausted"), nil
		default:
			return filter.Action{}, err
		}
	}
	if retry == 0 {
		return filter.Continue(), nil
	}
	if f.dryRun {
		wouldBlock.Inc()
		return filter.Continue(), nil
	}
	return filter.Stop(filter.Reply{
		Status:  http.StatusTooManyRequests,
		Details: "rate_limited",
		HeaderOps: []filter.HeaderOp{{
			Kind: filter.HeaderSet, Name: "retry-after", Value: strconv.FormatInt(retry, 10),
		}},
	}), nil
}

func (f *requestFilter) failure(status int, details string) filter.Action {
	if f.dryRun {
		return filter.ContinueOnError()
	}
	return filter.StopOnError(filter.Reply{Status: status, Details: details})
}
