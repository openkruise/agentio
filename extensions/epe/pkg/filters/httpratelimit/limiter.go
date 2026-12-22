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

	"golang.org/x/time/rate"

	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

const maxBuckets = 10_000

var (
	errMissingIdentity = errors.New("missing caller identity")
	errCapacity        = errors.New("no available rate limit bucket")
)

// A limiter admits one request or reports the wait in whole seconds.
// A positive wait is an ordinary rate limit decision, not an error.
type limiter interface {
	take(caller *subject.Subject) (retryAfter int64, err error)
}

func newLimiter(shared bool, limit rate.Limit, burst int) limiter {
	if shared {
		return &sharedLimiter{bucket: rate.NewLimiter(limit, burst), limit: limit}
	}
	return &callerLimiter{limit: limit, burst: burst}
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

// Hits on different callers never take the insertion lock. Only a new
// caller at capacity needs to inspect a candidate for reuse.
type callerLimiter struct {
	limit rate.Limit
	burst int
	byKey sync.Map // string -> *callerBucket

	mu    sync.Mutex
	slots []*callerBucket
	next  int
}

type callerBucket struct {
	mu     sync.Mutex // serializes charging with reassignment
	key    string
	bucket *rate.Limiter
}

func (l *callerLimiter) take(caller *subject.Subject) (int64, error) {
	key := callerKey(caller)
	if key == "" {
		return 0, errMissingIdentity
	}
	for {
		slot := l.lookup(key)
		if slot == nil {
			return 0, errCapacity
		}
		slot.mu.Lock()
		if slot.key != key {
			// The slot changed owners between lookup and lock acquisition.
			slot.mu.Unlock()
			continue
		}
		retry := consume(slot.bucket, l.limit)
		slot.mu.Unlock()
		return retry, nil
	}
}

func (l *callerLimiter) lookup(key string) *callerBucket {
	if v, ok := l.byKey.Load(key); ok {
		return v.(*callerBucket)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok := l.byKey.Load(key); ok {
		return v.(*callerBucket)
	}

	var slot *callerBucket
	if len(l.slots) < maxBuckets {
		slot = &callerBucket{key: key, bucket: rate.NewLimiter(l.limit, l.burst)}
		l.slots = append(l.slots, slot)
	} else {
		// Probe one slot per miss in round-robin order. Only a full
		// bucket is equivalent to a new bucket for both callers.
		slot = l.slots[l.next]
		l.next = (l.next + 1) % maxBuckets
		slot.mu.Lock()
		defer slot.mu.Unlock()
		if slot.bucket.Tokens() < float64(l.burst) {
			return nil
		}
		l.byKey.Delete(slot.key)
		slot.key = key
	}
	l.byKey.Store(key, slot)
	return slot
}
