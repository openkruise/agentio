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

package configv1

import (
	"slices"
	"testing"
)

func TestEgressAuthorization(t *testing.T) {
	for _, raw := range []string{"192.0.2.1", "invalid", "192.0.2.0/33", "::ffff:192.0.2.0/120", "fe80::1%eth0/128"} {
		if err := (&EgressAuthorization{DeniedCidrs: []string{raw}}).Validate(); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	config := &EgressAuthorization{DeniedCidrs: []string{
		"2001:db8::1/64", "192.0.2.9/24", "192.0.2.0/24", "127.0.0.1/8", "100.100.100.200/32",
	}}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	mandatory := []string{
		"127.0.0.0/8", "::1/128", "0.0.0.0/8", "::/128", "169.254.0.0/16", "fe80::/10",
		"100.100.100.200/32", "fd20:ce::254/128", "fd20:ce::252/128", "fd00:ec2::254/128", "fd00:ec2::23/128",
		"64:ff9b::/104", "64:ff9b::7f00:0/104", "64:ff9b::a9fe:0/112", "64:ff9b::6464:64c8/128",
	}
	want := append(mandatory, "192.0.2.0/24", "2001:db8::/64")
	if got := config.EffectiveDeniedCIDRs(); !slices.Equal(got, want) {
		t.Fatalf("effective CIDRs = %v, want %v", got, want)
	}
	if config.DeniedCidrs[0] != "2001:db8::1/64" {
		t.Fatal("normalization mutated input")
	}
	for _, config := range []*EgressAuthorization{nil, {}} {
		if err := config.Validate(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(config.EffectiveDeniedCIDRs(), mandatory) {
			t.Fatal("empty configuration removed mandatory restrictions")
		}
	}
}
