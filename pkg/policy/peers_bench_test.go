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

package policy

import (
	"fmt"
	"strings"
	"testing"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
)

func BenchmarkServicePeerCompilation(b *testing.B) {
	// Each letter identifies a Service. Spaces separate rules.
	for _, tc := range []struct {
		endpoints int
		refs      string
	}{
		{1, "A"},
		{200, "A"},
		{200, "A A A A"},
		{200, "A B C D"},
		{200, "ABCD EFGH IJKL MNOP"},
		{200, "ABCD ABEF ABGH ABIJ"},
		{200, "ABCD ABCD ABCD ABCD"},
		{200, "ABCDEFGHIJKLMNOPQRST"},
		{10000, "A A A A"},
	} {
		b.Run(fmt.Sprintf("endpoints=%d/%s", tc.endpoints, tc.refs), func(b *testing.B) {
			inputs := benchmarkServiceInputs(b, tc.endpoints, tc.refs)
			rules := model.TrafficPolicyRules{Egress: &agentsv1alpha1.TrafficPolicyDirection{}}
			refs := strings.Fields(tc.refs)
			for i, group := range refs {
				var peers []agentsv1alpha1.TrafficPolicyPeer
				for _, ref := range group {
					name := fmt.Sprintf("svc-%d", ref-'A')
					peers = append(peers, agentsv1alpha1.TrafficPolicyPeer{
						Service: &agentsv1alpha1.TrafficPolicyServiceRef{Name: name},
					})
				}
				rule := agentsv1alpha1.TrafficPolicyRule{Action: agentsv1alpha1.RuleActionAllow}
				if i < len(refs)/2 {
					if rules.Ingress == nil {
						rules.Ingress = &agentsv1alpha1.TrafficPolicyDirection{}
					}
					rule.From = peers
					rules.Ingress.Rules = append(rules.Ingress.Rules, rule)
				} else {
					rule.To = peers
					rules.Egress.Rules = append(rules.Egress.Rules, rule)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := CompileTrafficPolicyRules(krt.TestingDummyContext{}, rules, "ns", inputs); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchmarkServiceInputs(b *testing.B, size int, refs string) TrafficPolicyInputs {
	var services []*corev1.Service
	var parts []*discoveryv1.EndpointSlice
	seen := make(map[rune]bool)
	for _, key := range refs {
		if key == ' ' || seen[key] {
			continue
		}
		seen[key] = true
		i := int(key - 'A')
		name := fmt.Sprintf("svc-%d", i)
		services = append(services, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns"},
			Spec:       corev1.ServiceSpec{ClusterIP: fmt.Sprintf("172.16.0.%d", i+1)},
		})
		for start := 0; start < size; start += 100 {
			part := &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:      fmt.Sprintf("%s-%d", name, start),
					Namespace: "ns",
					Labels:    map[string]string{discoveryv1.LabelServiceName: name},
				},
				AddressType: discoveryv1.AddressTypeIPv4,
			}
			for k := start; k < min(size, start+100); k++ {
				ip := fmt.Sprintf("10.%d.%d.%d", i+1, k/250, k%250+1)
				part.Endpoints = append(part.Endpoints, discoveryv1.Endpoint{Addresses: []string{ip}})
			}
			parts = append(parts, part)
		}
	}
	stop := krt.WithStop(b.Context().Done())
	return testTrafficPolicyInputs("root", krt.NewStaticCollection(nil, services, stop),
		krt.NewStaticCollection(nil, parts, stop), nil, nil)
}
