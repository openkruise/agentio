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

package profilestore

import (
	"strconv"
	"testing"
	"time"

	v1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	agentsfake "github.com/openkruise/agents-api/client/clientset/versioned/fake"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	k8stesting "k8s.io/client-go/testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/pkg/krt"
)

// BenchmarkKubernetesProfilePublication measures the path from informer updates
// through compilation and debounce to a new EPE policy snapshot.
func BenchmarkKubernetesProfilePublication(b *testing.B) {
	const resident = 10_000
	const namespace = "bench"
	for _, burst := range []int{1, 100, 1000} {
		b.Run("updates="+strconv.Itoa(burst), func(b *testing.B) {
			objects := make([]runtime.Object, resident)
			for i := range objects {
				p := newTestProfile("p"+strconv.Itoa(i), namespace, map[string]string{"app": "agent"})
				p.ResourceVersion = "1"
				objects[i] = p
			}
			client := newProfileTestClient(objects...)
			watcher := watch.NewFakeWithOptions(watch.FakeOptions{ChannelSize: burst})
			client.AgentsAPI().(*agentsfake.Clientset).PrependWatchReactor(
				"securityprofiles", k8stesting.DefaultWatchReactor(watcher, nil),
			)
			ctx := b.Context()
			profiles := NewCollection(client, nil, nil, ctx.Done())
			store := NewStore(0)
			published := make(chan int, resident)
			reg := profiles.register(func(events []krt.Event[securityprofile.Profile]) {
				store.applyBatch(events)
				published <- len(events)
			}, store.notifyKeys)
			defer reg.UnregisterHandler()
			client.Run(ctx.Done())

			waitForEvents := func(want int) int {
				deadline := time.NewTimer(10 * time.Second)
				defer deadline.Stop()
				delivered, publications := 0, 0
				for delivered < want {
					select {
					case n := <-published:
						delivered += n
						publications++
					case <-deadline.C:
						b.Fatalf("published %d of %d profile events", delivered, want)
					}
				}
				if delivered != want {
					b.Fatalf("published %d profile events, want %d", delivered, want)
				}
				return publications
			}
			waitForEvents(resident)
			if !reg.WaitUntilSynced(ctx.Done()) {
				b.Fatal("profile registration did not sync")
			}
			b.ReportAllocs()

			publications := 0
			for version := 2; b.Loop(); version++ {
				rv := strconv.Itoa(version)
				for _, obj := range objects[:burst] {
					profile := obj.(*v1alpha1.SecurityProfile).DeepCopy()
					profile.ResourceVersion = rv
					watcher.Modify(profile)
				}
				publications += waitForEvents(burst)
				snapshot := store.snapshot.Load()
				for _, obj := range objects[:burst] {
					name := types.NamespacedName{Namespace: namespace, Name: obj.(*v1alpha1.SecurityProfile).Name}
					if got := snapshot.installed.selector[name]; got == nil || got.Meta.Version != rv {
						b.Fatalf("profile %s did not publish version %s", name, rv)
					}
				}
			}
			b.ReportMetric(float64(publications)/float64(b.N), "publications/op")
		})
	}
}
