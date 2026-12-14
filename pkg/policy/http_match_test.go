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

package policy

import "testing"

// An un-defaulted path match type must behave as Prefix, mirroring the CRD's
// +kubebuilder:default:=Prefix rather than never matching.
func TestMatchPath_EmptyTypeDefaultsToPrefix(t *testing.T) {
	rm := HTTPMatch{Paths: []pathMatcher{{Value: "/api"}}} // Type left empty

	if !rm.matchPath("/api/v1/things") {
		t.Error("empty path match type should behave as Prefix and match /api/v1/things")
	}
	if !rm.matchPath("/api") {
		t.Error("empty path match type should match the prefix itself")
	}
	if rm.matchPath("/other") {
		t.Error("empty path match type must not match an unrelated path")
	}
}

// The header/query counterpart already defaults to Exact; pin it so the two
// stay deliberately different rather than accidentally so.
func TestMatchValue_EmptyTypeDefaultsToExact(t *testing.T) {
	sm := stringMatcher{Name: "x-k", Value: "exact-value"}

	if !sm.matchValue("exact-value") {
		t.Error("empty string match type should behave as Exact")
	}
	if sm.matchValue("exact-value-and-more") {
		t.Error("empty string match type must not prefix-match")
	}
}
