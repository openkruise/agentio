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

package model

import (
	"strconv"
	"testing"

	configv1 "github.com/openkruise/agentio/api/config/v1"
)

func descriptorRule(keys ...string) *configv1.NetworkLimitRule {
	rule := &configv1.NetworkLimitRule{}
	for _, key := range keys {
		rule.Actions = append(rule.Actions, &configv1.NetworkLimitAction{
			FilterState: &configv1.NetworkLimitFilterStateAction{Key: key, DescriptorKey: key},
		})
	}
	return rule
}

func TestDescriptorLayoutDuplicateIdentity(t *testing.T) {
	rules := []*configv1.NetworkLimitRule{
		descriptorRule("a"), descriptorRule("b"), descriptorRule("a", "b"), descriptorRule("b", "a"),
	}
	descriptors := [][]*configv1.NetworkLimitDescriptorEntry{
		{{Key: "a"}},
		{{Key: "b"}},
		{{Key: "a"}, {Key: "b", Value: "x"}},
		{{Key: "b"}, {Key: "a", Value: "x"}},
		{{Key: "a", Value: "x"}, {Key: "b", Value: "y\x00z"}},
		{{Key: "a", Value: "x\x00y"}, {Key: "b", Value: "z"}},
	}
	if err := validateDescriptorLayout("limit", rules, [][]*configv1.NetworkLimitDescriptorEntry{nil}); err == nil {
		t.Fatal("accepted a descriptor without entries")
	}
	for _, size := range []int{6, 16, 17} {
		for len(descriptors) < size {
			descriptors = append(
				descriptors,
				[]*configv1.NetworkLimitDescriptorEntry{{Key: "a", Value: strconv.Itoa(len(descriptors))}},
			)
		}
		if err := validateDescriptorLayout("limit", rules, descriptors); err != nil {
			t.Fatalf("distinct descriptors: %v", err)
		}
		for _, duplicate := range [][]*configv1.NetworkLimitDescriptorEntry{
			{{Key: "a"}},
			{{Key: "a"}, {Key: "b", Value: "x"}},
		} {
			err := validateDescriptorLayout("limit", rules, append(descriptors, duplicate))
			if err == nil || err.Error() != "limit.descriptors["+strconv.Itoa(size)+"] duplicates earlier entries" {
				t.Fatalf("expected the duplicate at index %d, got %v", size, err)
			}
		}
	}
}

func TestDescriptorLayoutSmallCompoundAllocations(t *testing.T) {
	rules := []*configv1.NetworkLimitRule{descriptorRule("scope", "sandbox")}
	descriptors := make([][]*configv1.NetworkLimitDescriptorEntry, 16)
	for i := range descriptors {
		descriptors[i] = []*configv1.NetworkLimitDescriptorEntry{
			{Key: "scope", Value: "gateway"},
			{Key: "sandbox", Value: strconv.Itoa(i)},
		}
	}
	allocs := func(n int) float64 {
		return testing.AllocsPerRun(100, func() {
			if err := validateDescriptorLayout("limit", rules, descriptors[:n]); err != nil {
				t.Fatal(err)
			}
		})
	}
	one := allocs(1)
	for _, size := range []int{3, 10, 16} {
		if got := allocs(size); got > one {
			t.Fatalf("%d compound descriptors: %v allocations, want at most %v", size, got, one)
		}
	}
}

func BenchmarkDescriptorLayout(b *testing.B) {
	rules := []*configv1.NetworkLimitRule{descriptorRule("sandbox")}
	for _, size := range []int{1, 10, 100, 1000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			descriptors := make([][]*configv1.NetworkLimitDescriptorEntry, size)
			for i := range descriptors {
				descriptors[i] = []*configv1.NetworkLimitDescriptorEntry{{Key: "sandbox", Value: strconv.Itoa(i)}}
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := validateDescriptorLayout("limit", rules, descriptors); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
