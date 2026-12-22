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
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

// BenchmarkRequestHeaders assigns disjoint caller sets to parallel workers.
// Both cases use per-caller limits and warm the same number of buckets per
// rule. SeparateRules gives each worker its own rule as a contention baseline.
func BenchmarkRequestHeaders(b *testing.B) {
	workers := runtime.GOMAXPROCS(0)
	perWorker := max(1, 1024/workers)
	callers := make([]string, workers*perWorker)
	for i := range callers {
		callers[i] = fmt.Sprintf("cluster/group/Pod/default/app-%06d", i)
	}

	for _, tc := range []struct {
		name    string
		payload string
		want    filter.ActionKind
	}{
		{"Allow", `{"requests":100000000}`, filter.KindContinue},
		{"Reject", `{"requests":1,"per":"24h"}`, filter.KindStop},
	} {
		for _, setup := range []struct {
			name  string
			rules int
		}{
			{"OneRule", 1},
			{"SeparateRules", workers},
		} {
			b.Run(tc.name+"/"+setup.name, func(b *testing.B) {
				ctx := b.Context()
				rules := make([]requestFilter, setup.rules)
				for i := range rules {
					cfg, err := parse([]byte(tc.payload))
					if err != nil {
						b.Fatal(err)
					}
					rules[i].cfg = cfg
					var s filter.Stream
					for _, uid := range callers {
						s.Caller.Subject.Workload.UID = uid
						action, err := rules[i].OnRequestHeaders(ctx, &s)
						if err != nil || action.Kind() != filter.KindContinue {
							b.Fatalf("warmup: action %v, error %v", action.Kind(), err)
						}
					}
				}

				var next atomic.Int32
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					worker := int(next.Add(1)) - 1
					f := &rules[worker%len(rules)]
					ids := callers[worker*perWorker : (worker+1)*perWorker]
					var s filter.Stream
					i := 0
					for pb.Next() {
						s.Caller.Subject.Workload.UID = ids[i]
						action, err := f.OnRequestHeaders(ctx, &s)
						if err != nil || action.Kind() != tc.want {
							b.Errorf("action %v, want %v, error %v", action.Kind(), tc.want, err)
							return
						}
						i++
						if i == len(ids) {
							i = 0
						}
					}
				})
			})
		}
	}
}
