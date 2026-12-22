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

func TestBucketRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, err := parse([]byte(`{"requests":2,"per":"5s","burst":1}`))
		if err != nil {
			t.Fatal(err)
		}
		check := func(want int64) {
			t.Helper()
			if got, ok := cfg.take("a"); !ok || got != want {
				t.Fatalf("take = (%d, %t), want (%d, true)", got, ok, want)
			}
		}
		check(0)
		check(3)
		time.Sleep(2 * time.Second)
		check(1)
		time.Sleep(500 * time.Millisecond)
		check(0)
	})
}

func TestIndependentProjectionsAndConcurrentBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw := []byte(`{"requests":8}`)
		cfg, err := parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		var admitted atomic.Int32
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				if retry, ok := cfg.take("a"); ok && retry == 0 {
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
		if retry, ok := other.take("a"); !ok || retry != 0 {
			t.Fatal("two rules shared a bucket")
		}
		time.Sleep(time.Second / 8)
		if retry, ok := cfg.take("a"); !ok || retry != 0 {
			t.Fatal("default period did not refill one token")
		}
	})
}

func TestCapacityPreservesActiveBuckets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, err := parse([]byte(`{"requests":1}`))
		if err != nil {
			t.Fatal(err)
		}
		for i := range maxBuckets {
			if retry, ok := cfg.take(fmt.Sprint(i)); !ok || retry != 0 {
				t.Fatalf("bucket %d denied", i)
			}
		}
		if _, ok := cfg.take("new"); ok {
			t.Fatal("admitted a new caller by evicting a depleted bucket")
		}
		if retry, ok := cfg.take("0"); !ok || retry != 1 {
			t.Fatal("oldest caller received a fresh burst")
		}
		time.Sleep(time.Second)
		if retry, ok := cfg.take("new"); !ok || retry != 0 {
			t.Fatal("fully refilled bucket was not reclaimed")
		}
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
		cfg, err := parse([]byte(tc.payload))
		if err != nil {
			t.Fatal(err)
		}
		f := &requestFilter{cfg: cfg}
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
