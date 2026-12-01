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

package main

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	dnsv1 "github.com/openkruise/agentio/api/dns/v1"
)

func TestValidateAnswer(t *testing.T) {
	for _, tc := range []struct {
		answer    *dnsv1.ResolveResponse
		wantError bool
	}{
		{&dnsv1.ResolveResponse{}, true},
		{&dnsv1.ResolveResponse{Addresses: []string{"192.0.2.7"}}, true},
		{&dnsv1.ResolveResponse{Addresses: []string{"192.0.2.8"}, ExpiresAt: timestamppb.Now()}, true},
		{&dnsv1.ResolveResponse{
			ExpiresAt: timestamppb.Now(),
			Error:     &dnsv1.ResolveError{Code: dnsv1.ResolveErrorCode_NAME_NOT_FOUND},
		}, true},
		{&dnsv1.ResolveResponse{
			Addresses: []string{"192.0.2.7"},
			ExpiresAt: timestamppb.Now(),
			Error: &dnsv1.ResolveError{
				Family:  dnsv1.AddressFamily_IPV6_ONLY.Enum(),
				Message: "timeout",
				Code:    dnsv1.ResolveErrorCode_LOOKUP_FAILED,
			},
		}, true},
		{&dnsv1.ResolveResponse{Addresses: []string{"192.0.2.7"}, ExpiresAt: timestamppb.Now()}, false},
		// Zero-TTL answers are valid for the uncached scenario.
		{&dnsv1.ResolveResponse{Addresses: []string{"192.0.2.7"}, ExpiresAt: timestamppb.New(time.Now().Add(-time.Second))}, false},
	} {
		if err := validateAnswer(tc.answer, "192.0.2.7"); (err != nil) != tc.wantError {
			t.Fatalf("answer %v: %v, want error %v", tc.answer, err, tc.wantError)
		}
	}
}
