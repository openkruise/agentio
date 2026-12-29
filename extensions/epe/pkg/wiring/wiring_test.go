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
package wiring

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extensionprovider"
)

// The action order inside one rule is a load-bearing, machine-checked
// contract. Rules themselves are evaluated in policy order by the engine.
func TestBuildFiltersOrderIsExplicit(t *testing.T) {
	regs, err := BuildFilters(
		Deps{Providers: &extensionprovider.Registry{}},
	)
	if err != nil {
		t.Fatalf("BuildFilters: %v", err)
	}
	want := []string{
		"block", "httpratelimit", "mcpacl", "headermutation", "httpcallout",
		"tokentransform", "oauth2", "proxy", "bypass",
	}
	if len(regs) != len(want) {
		t.Fatalf("got %d registrations, want %d", len(regs), len(want))
	}
	for i, reg := range regs {
		if reg.Name != want[i] {
			t.Errorf("position %d = %q, want %q", i, reg.Name, want[i])
		}
	}
}

func TestHTTPRateLimitBucketCapacity(t *testing.T) {
	for _, tc := range []struct {
		capacity int
		want     filter.ActionKind
	}{
		{0, filter.KindStop},     // Default capacity retains both callers.
		{1, filter.KindContinue}, // Caller b evicts a.
	} {
		regs, err := BuildFilters(Deps{
			Providers:                      &extensionprovider.Registry{},
			HTTPRateLimitMaxBucketsPerRule: tc.capacity,
		})
		if err != nil {
			t.Fatal(err)
		}
		idx := slices.IndexFunc(regs, func(r filter.Registration) bool { return r.Name == "httpratelimit" })
		reg := regs[idx]
		cfg, err := reg.Parse(json.RawMessage(`{"requests":1,"per":"1h"}`))
		if err != nil {
			t.Fatal(err)
		}
		for i, uid := range []string{"a", "b", "a"} {
			var s filter.Stream
			s.Caller.Subject.Workload.UID = uid
			f := reg.New(filter.ErasedRuleConfig{Cfg: cfg})
			action, err := f.OnRequestHeaders(t.Context(), &s)
			if err != nil {
				t.Fatal(err)
			}
			want := filter.KindContinue
			if i == 2 {
				want = tc.want
			}
			if action.Kind() != want {
				t.Fatalf("capacity %d, request %d: got %v, want %v", tc.capacity, i, action.Kind(), want)
			}
		}
	}
}

func TestValidationUsesProductionParsers(t *testing.T) {
	production, err := BuildFilters(Deps{Providers: &extensionprovider.Registry{}})
	if err != nil {
		t.Fatal(err)
	}
	validation, err := BuildValidationFilters()
	if err != nil {
		t.Fatal(err)
	}
	if len(production) != len(validation) {
		t.Fatal("validation filter set differs from production")
	}
	for i, reg := range production {
		if validation[i].Name != reg.Name {
			t.Fatalf("validation filter %d differs", i)
		}
		for _, payload := range []string{minimalPayloads[reg.Name], `{}`, `{"broken`} {
			_, want := reg.Parse(json.RawMessage(payload))
			_, got := validation[i].Parse(json.RawMessage(payload))
			if (got == nil) != (want == nil) {
				t.Errorf("%s: validation=%v, production=%v", reg.Name, got, want)
			}
		}
	}
}
