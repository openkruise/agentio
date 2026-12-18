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

package route

import (
	"encoding/json"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

func TestWeightedDestinations(t *testing.T) {
	cfg, err := parse(json.RawMessage(`{"destinations":[
		{"host":"a.example","port":443,"weight":8},
		{"host":"disabled.example","port":443,"weight":0},
		{"host":"B.Example.","port":8443,"weight":2},
		{"host":"192.0.2.1","port":80}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.total != 11 {
		t.Fatalf("total = %d, want 11", cfg.total)
	}
	for i := range cfg.total {
		want := filter.RouteDestination{Host: "a.example", Port: 443}
		if i >= 8 {
			want = filter.RouteDestination{Host: "b.example", Port: 8443}
		}
		if i == 10 {
			want = filter.RouteDestination{Host: "192.0.2.1", Port: 80}
		}
		if got := cfg.pick(i).target; got != want {
			t.Fatalf("pick(%d) = %v, want %v", i, got, want)
		}
	}
	f := New(filter.RuleConfig[Config]{Cfg: cfg})
	act, err := f.OnRequestHeaders(t.Context(), &filter.Stream{})
	if err != nil {
		t.Fatal(err)
	}
	selected := act.Mutations()[0].Route.Destination
	found := false
	for _, d := range cfg.destinations {
		if d.target == *selected {
			found = true
		}
	}
	if !found {
		t.Fatalf("unexpected destination %v", selected)
	}
	selected.Host = "mutated"
	for _, d := range cfg.destinations {
		if d.target.Host == "mutated" {
			t.Fatal("requests share mutable route state")
		}
	}
}

func TestRejectInvalidDestinations(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"destinations":[]}`,
		`{"destinations":[{"host":"*.example","port":443}]}`,
		`{"destinations":[{"host":"fe80::1%en0","port":443}]}`,
		`{"destinations":[{"host":"gateway:123","port":443}]}`,
		`{"destinations":[{"host":"gateway"}]}`,
		`{"destinations":[{"host":"gateway","port":65536}]}`,
		`{"destinations":[{"host":"gateway","port":443,"weight":-1}]}`,
		`{"destinations":[{"host":"gateway","port":443,"weight":0}]}`,
		`{"destinations":[{"host":"gateway","port":443,"weigth":42}]}`,
	} {
		if _, err := parse(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if d := Descriptor(); d.Phases != filter.PhaseRequestHeaders || d.OnError(Config{}) != filter.FailClosed {
		t.Fatal("route must run at request headers with FailClosed")
	}
}
