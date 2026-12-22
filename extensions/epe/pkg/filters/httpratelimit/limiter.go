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
	"errors"
	"math"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/time/rate"

	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

const maxBuckets = 10_000

var errMissingIdentity = errors.New("missing caller identity")

// A limiter admits one request or reports the wait in whole seconds.
// A positive wait is an ordinary rate limit decision, not an error.
type limiter interface {
	take(caller *subject.Subject) (retryAfter int64, err error)
}

func newLimiter(shared bool, limit rate.Limit, burst int) (limiter, error) {
	if shared {
		return &sharedLimiter{bucket: rate.NewLimiter(limit, burst), limit: limit}, nil
	}
	cache, err := simplelru.NewLRU[string, *rate.Limiter](maxBuckets, nil)
	if err != nil {
		return nil, err
	}
	return &callerLimiter{limit: limit, burst: burst, cache: cache}, nil
}

type sharedLimiter struct {
	bucket *rate.Limiter
	limit  rate.Limit
}

func (l *sharedLimiter) take(_ *subject.Subject) (int64, error) {
	return consume(l.bucket, l.limit), nil
}

func consume(bucket *rate.Limiter, limit rate.Limit) int64 {
	now := time.Now()
	if bucket.AllowN(now, 1) {
		return 0
	}
	seconds := (1 - bucket.TokensAt(now)) / float64(limit)
	return max(1, int64(math.Ceil(seconds)))
}

func callerKey(s *subject.Subject) string {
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

type callerLimiter struct {
	limit rate.Limit
	burst int
	mu    sync.Mutex
	cache *simplelru.LRU[string, *rate.Limiter]
}

func (l *callerLimiter) take(caller *subject.Subject) (int64, error) {
	key := callerKey(caller)
	if key == "" {
		return 0, errMissingIdentity
	}
	// A request keeps its bucket even if another caller evicts it.
	// The limiter synchronizes consumption independently of the LRU.
	return consume(l.bucket(key), l.limit), nil
}

// Like Envoy's dynamic descriptors, every lookup refreshes recency before
// admission. Eviction discards any remaining budget or deficit.
func (l *callerLimiter) bucket(key string) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if bucket, ok := l.cache.Get(key); ok {
		return bucket
	}
	bucket := rate.NewLimiter(l.limit, l.burst)
	l.cache.Add(key, bucket)
	return bucket
}
