// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package compiler

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
)

// Measure one input change through publication by the compiler, excluding initial sync.
// Only feed the Kubernetes sources used by protectedBackends, so ordinary Service
// discovery does not contribute Address updates of its own.
func BenchmarkSystemSecurityProfileUpdate(b *testing.B) {
	for _, workloads := range []int{1_000, 10_000} {
		for _, tc := range []struct {
			change    string
			endpoints int
		}{
			{"config", 10},
			{"service", 10},
			{"endpoint", 10},
			{"endpoint", 1_000},
			{"endpoint", 10_000},
		} {
			name := fmt.Sprintf("%s/workloads=%d/endpoints=%d", tc.change, workloads, tc.endpoints)
			b.Run(name, func(b *testing.B) {
				benchmarkSystemSecurityProfileUpdate(b, tc.change, workloads, tc.endpoints)
			})
		}
	}
}

func benchmarkSystemSecurityProfileUpdate(b *testing.B, change string, workloadCount, endpointCount int) {
	stop := b.Context().Done()
	opt := krt.WithStop(stop)
	workloads := make([]model.Workload, workloadCount)
	for i := range workloads {
		workloads[i] = testWorkload("demo", fmt.Sprintf("client-%d", i), fmt.Sprintf("10.1.%d.%d", i/256, i%256))
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "system", Name: "epe"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.0.0.1"},
	}
	var slices []*discoveryv1.EndpointSlice
	for i := range endpointCount {
		if i%100 == 0 {
			slices = append(slices, &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: svc.Namespace,
					Name:      fmt.Sprintf("epe-%d", i/100),
					Labels:    map[string]string{discoveryv1.LabelServiceName: svc.Name},
				},
				AddressType: discoveryv1.AddressTypeIPv4,
			})
		}
		slice := slices[i/100]
		slice.Endpoints = append(
			slice.Endpoints,
			discoveryv1.Endpoint{Addresses: []string{fmt.Sprintf("10.2.%d.%d", i/256, i%256)}},
		)
	}
	replacement := slices[0].DeepCopy()
	replacement.Endpoints[0].Addresses[0] = "10.3.0.1"
	empty := model.AgentioConfiguration{Value: &configv1.AgentioConfig{}}
	enabled := model.AgentioConfiguration{Value: &configv1.AgentioConfig{
		ProtectedBackends: []*configv1.ProtectedBackend{{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name}},
	}}
	configs := krt.NewMutableCollection(nil, []model.AgentioConfiguration{enabled}, opt)
	services := krt.NewMutableCollection(nil, []*corev1.Service{svc}, opt)
	endpoints := krt.NewMutableCollection(nil, slices, opt)
	inputs := validCompilerInputs(stop)
	inputs.Workloads = krt.NewStaticCollection(nil, workloads, opt)
	inputs.AgentioConfig = configs.AsCollection()
	inputs.KubernetesServices = services.AsCollection()
	inputs.EndpointSlices = endpoints.AsCollection()
	compiler, err := New(inputs, krt.NewOptionsBuilder(stop, "", nil))
	if err != nil {
		b.Fatal(err)
	}
	waitSynced(b, compiler)
	var updates, referenceChanges atomic.Uint64
	published := make(chan krt.Event[model.Resource], 1)
	reg := compiler.Resources().RegisterBatch(func(events []krt.Event[model.Resource]) {
		for _, event := range events {
			switch event.Latest().Key.TypeURL {
			case model.SecurityProfileType:
				published <- event
			case model.AddressType:
				updates.Add(1)
				// A transient UID change can publish the same Address twice.
				// Only count the actual attachment transition for synchronization.
				if (event.Old.Facts.References == nil) != (event.New.Facts.References == nil) {
					referenceChanges.Add(1)
				}
			}
		}
	}, false)
	b.Cleanup(reg.UnregisterHandler)
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	b.ReportAllocs()
	var maxBytes int
	var restore bool
	for b.Loop() {
		before := referenceChanges.Load()
		switch change {
		case "config":
			if restore {
				configs.UpdateObject(enabled)
			} else {
				configs.UpdateObject(empty)
			}
		case "service":
			if restore {
				services.UpdateObject(svc)
			} else {
				services.DeleteObject("system/epe")
			}
		case "endpoint":
			if restore {
				endpoints.UpdateObject(slices[0])
			} else {
				endpoints.UpdateObject(replacement)
			}
		}
		restore = !restore
		timer.Reset(time.Minute)
		select {
		case event := <-published:
			// Include WDS propagation if the profile itself was added or removed.
			if event.Old == nil || event.New == nil {
				waitForAddressUpdates(b, &referenceChanges, before+uint64(workloadCount))
			}
			maxBytes = max(maxBytes, len(event.Latest().Value.Value))
		case <-timer.C:
			b.Fatalf("system profile update timed out: %v", compiler.Failures())
		}
	}
	b.ReportMetric(float64(updates.Load())/float64(b.N), "addresses/op")
	b.ReportMetric(float64(maxBytes), "max-profile-B")
}

// An ordinary outbound destination misses every protected IP and traverses the entire deny rule.
func BenchmarkSystemSecurityProfileMiss(b *testing.B) {
	target := netip.MustParseAddrPort("192.0.2.1:443")
	for _, count := range []int{0, 10, 100, 1_000, 10_000} {
		b.Run(fmt.Sprintf("addresses=%d", count), func(b *testing.B) {
			addresses := make([]string, count)
			for i := range addresses {
				addresses[i] = fmt.Sprintf("10.2.%d.%d", i/256, i%256)
			}
			tcp, err := policy.CompileTCPRules(systemTCPRules(addresses, nil))
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, index := policy.MatchTCPRules(tcp.Rules, target); index != -1 {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}
