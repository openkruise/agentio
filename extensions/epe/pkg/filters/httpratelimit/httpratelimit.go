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
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/metrics"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

// FilterName identifies the filter in policy payloads and telemetry.
const FilterName = "httpratelimit"

const maxBuckets = 10_000

var wouldBlock = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "epe_http_rate_limit_would_block_total",
	Help: "Requests exceeding a dry-run rate limit.",
})

func init() {
	metrics.Registry.MustRegister(wouldBlock)
}

type config struct {
	shared bool
	dryRun bool
	// Keep mutable state behind a method value so that deep comparisons
	// of projected configs never traverse a live cache.
	take func(key string) (retryAfter int64, ok bool)
}

type requestFilter struct {
	filter.PassThrough
	cfg config
}

func (f *requestFilter) OnRequestHeaders(_ context.Context, s *filter.Stream) (filter.Action, error) {
	var key string
	if !f.cfg.shared {
		key = callerKey(s.Caller.Subject)
		if key == "" {
			return f.failure(http.StatusForbidden, "rate_limit_missing_identity"), nil
		}
	}

	retry, ok := f.cfg.take(key)
	if !ok {
		return f.failure(http.StatusServiceUnavailable, "rate_limit_capacity_exhausted"), nil
	}
	if retry == 0 {
		return filter.Continue(), nil
	}
	if f.cfg.dryRun {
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
	if f.cfg.dryRun {
		return filter.ContinueOnError()
	}
	return filter.StopOnError(filter.Reply{Status: status, Details: details})
}

func callerKey(s subject.Subject) string {
	if uid := s.Sandbox.String(); uid != "" {
		return "sandbox:" + uid
	}
	if s.Workload.UID != "" {
		return "workload:" + s.Workload.UID
	}
	if s.Workload.HasIdentity() {
		return "pod:" + s.Workload.String()
	}
	return ""
}

// A projection owns its buckets. Per-request filter instances share them
// until the rule is reprojected, independent of its position in the match list.
type buckets struct {
	mu    sync.Mutex
	limit rate.Limit
	burst int
	cache *simplelru.LRU[string, *rate.Limiter]
}

// take returns the whole seconds until the next token, zero on admission.
// A false result means the cache has no safe slot for a new caller.
func (b *buckets) take(key string) (int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	lim, ok := b.cache.Peek(key)
	if !ok {
		// Only replace a fully refilled bucket. Evicting a busy caller
		// would grant it another burst when it returns.
		if b.cache.Len() == maxBuckets {
			candidate, oldest, _ := b.cache.GetOldest()
			if oldest.TokensAt(now) < float64(b.burst) {
				// Try a different candidate on the next miss. One depleted
				// bucket must not prevent reclamation for its entire refill.
				b.cache.Add(candidate, oldest)
				return 0, false
			}
		}
		lim = rate.NewLimiter(b.limit, b.burst)
	}
	if lim.AllowN(now, 1) {
		b.cache.Add(key, lim)
		return 0, true
	}
	seconds := (1 - lim.TokensAt(now)) / float64(b.limit)
	return max(1, int64(math.Ceil(seconds))), true
}
