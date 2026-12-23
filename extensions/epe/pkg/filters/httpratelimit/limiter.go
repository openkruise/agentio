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
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

const (
	// DefaultMaxBucketsPerRule bounds per-caller state when no override is supplied.
	DefaultMaxBucketsPerRule = 10_000
	sampleSize               = 8
)

var errMissingIdentity = errors.New("missing caller identity")

// A limiter admits one request or reports the wait in whole seconds.
// A positive wait is an ordinary rate limit decision, not an error.
type limiter interface {
	take(caller *subject.Subject) (retryAfter int64, err error)
}

func newLimiter(shared bool, limit rate.Limit, burst, maxBuckets int) limiter {
	if shared {
		return &sharedLimiter{bucket: rate.NewLimiter(limit, burst), limit: limit}
	}
	return &callerLimiter{limit: limit, burst: burst, maxBuckets: maxBuckets, start: time.Now()}
}

type sharedLimiter struct {
	bucket *rate.Limiter
	limit  rate.Limit
}

func (l *sharedLimiter) take(_ *subject.Subject) (int64, error) {
	return consume(l.bucket, l.limit, time.Now()), nil
}

func consume(bucket *rate.Limiter, limit rate.Limit, now time.Time) int64 {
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
	limit      rate.Limit
	burst      int
	maxBuckets int
	start      time.Time
	byKey      sync.Map // caller key -> *callerBucket

	// Only misses take mu. Each cached bucket occupies one slot for sampling.
	mu    sync.Mutex
	slots []*callerBucket
}

type callerBucket struct {
	key        string
	limiter    *rate.Limiter
	lastAccess atomic.Int64 // nanoseconds since the rule was projected
}

func (l *callerLimiter) take(caller *subject.Subject) (int64, error) {
	key := callerKey(caller)
	if key == "" {
		return 0, errMissingIdentity
	}
	v, ok := l.byKey.Load(key)
	if !ok {
		v = l.insert(key)
	}
	bucket := v.(*callerBucket)
	// Rejected requests also count as recent accesses.
	now := time.Now()
	bucket.lastAccess.Store(int64(now.Sub(l.start)))
	return consume(bucket.limiter, l.limit, now), nil
}

func (l *callerLimiter) insert(key string) *callerBucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok := l.byKey.Load(key); ok {
		return v.(*callerBucket)
	}
	bucket := &callerBucket{key: key, limiter: rate.NewLimiter(l.limit, l.burst)}
	bucket.lastAccess.Store(int64(time.Since(l.start)))
	if len(l.slots) < l.maxBuckets {
		l.slots = append(l.slots, bucket)
	} else {
		i := l.oldestSample(rand.IntN)
		victim := l.slots[i]
		// In-flight requests can still consume from the old bucket.
		l.byKey.Delete(victim.key)
		l.slots[i] = bucket
		bucketEvictions.Inc()
		if victim.limiter.Tokens() < float64(l.burst) {
			bucketEvictionsBeforeRefill.Inc()
		}
	}
	l.byKey.Store(key, bucket)
	return bucket
}

func (l *callerLimiter) oldestSample(pick func(int) int) int {
	oldest := pick(len(l.slots))
	for range sampleSize - 1 {
		i := pick(len(l.slots))
		if l.slots[i].lastAccess.Load() < l.slots[oldest].lastAccess.Load() {
			oldest = i
		}
	}
	return oldest
}
