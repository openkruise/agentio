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
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

func TestInvalidPayload(t *testing.T) {
	for _, raw := range []string{
		`{}`, `{"requests":0}`, `{"requests":-1}`, `{"requests":1.5}`,
		`{"requests":1,"per":"invalid"}`, `{"requests":1,"per":"0s"}`, `{"requests":1,"per":"-1s"}`,
		`{"requests":1,"burst":0}`, `{"requests":1,"burst":-1}`,
	} {
		if _, err := parse([]byte(raw)); err == nil {
			t.Errorf("accepted invalid payload %s", raw)
		}
	}
}

func workload(uid string) *subject.Subject {
	return &subject.Subject{Workload: subject.Workload{UID: uid}}
}

func TestBucketRefill(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := fmt.Appendf(nil, `{"requests":2,"per":"5s","burst":1,"shared":%t}`, shared)
				newFilter, err := parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				check := func(want int64) {
					t.Helper()
					got, err := newFilter().limiter.take(workload("a"))
					if err != nil || got != want {
						t.Fatalf("take = (%d, %v), want (%d, nil)", got, err, want)
					}
				}
				check(0)
				check(3)
				time.Sleep(2 * time.Second)
				check(1)
				time.Sleep(500 * time.Millisecond)
				check(0)
			})
		})
	}
}

func TestIndependentProjectionsAndConcurrentBurst(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				raw := fmt.Appendf(nil, `{"requests":8,"shared":%t}`, shared)
				newFilter, err := parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				var admitted atomic.Int32
				var wg sync.WaitGroup
				for i := range 64 {
					wg.Go(func() {
						caller := workload("a")
						if shared {
							caller = workload(fmt.Sprint(i))
						}
						retry, err := newFilter().limiter.take(caller)
						if err != nil {
							t.Error(err)
						} else if retry == 0 {
							admitted.Add(1)
						}
					})
				}
				wg.Wait()
				if got := admitted.Load(); got != 8 {
					t.Fatalf("admitted %d requests, want 8", got)
				}
				other, err := parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				if retry, err := other().limiter.take(workload("a")); err != nil || retry != 0 {
					t.Fatal("two rules shared a bucket")
				}
				time.Sleep(time.Second / 8)
				if retry, err := newFilter().limiter.take(workload("a")); err != nil || retry != 0 {
					t.Fatal("default period did not refill one token")
				}
			})
		})
	}
}

func TestLRUEvictsDepletedCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, err := newLimiter(false, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		check := func(uid string, want int64) {
			t.Helper()
			if retry, err := l.take(workload(uid)); err != nil || retry != want {
				t.Fatalf("caller %s: take = (%d, %v), want (%d, nil)", uid, retry, err, want)
			}
		}

		for i := range maxBuckets {
			check(fmt.Sprint(i), 0)
		}
		// No time passes. Even a rejected lookup makes caller 0 recent,
		// so the new caller displaces caller 1 despite its empty bucket.
		check("0", 1)
		check("new", 0)
		check("new", 1)
		check("0", 1)
		check("1", 0)
		check("1", 1)
	})
}

func TestMissingIdentityAndDryRun(t *testing.T) {
	s := &filter.Stream{}
	for _, tc := range []struct {
		payload    string
		status     int
		wouldBlock float64
	}{
		{`{"requests":1}`, http.StatusForbidden, 0},
		{`{"requests":1,"dryRun":true}`, 0, 0},
		{`{"requests":1,"shared":true,"per":"1h","dryRun":true}`, 0, 1},
	} {
		newFilter, err := parse([]byte(tc.payload))
		if err != nil {
			t.Fatal(err)
		}
		f := newFilter()
		before := testutil.ToFloat64(wouldBlock)
		for range 2 {
			action, err := f.OnRequestHeaders(t.Context(), s)
			if err != nil {
				t.Fatal(err)
			}
			if reply, stopped := action.Reply(); stopped != (tc.status != 0) || reply.Status != tc.status {
				t.Fatalf("%s: status = %d, want %d", tc.payload, reply.Status, tc.status)
			}
		}
		if got := testutil.ToFloat64(wouldBlock) - before; got != tc.wouldBlock {
			t.Fatalf("%s: unexpected dry-run exceedances %v", tc.payload, got)
		}
	}
}
