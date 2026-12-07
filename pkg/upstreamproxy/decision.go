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

package upstreamproxy

import "net/netip"

// NativeProtocol identifies the gateway capability for per-request proxy verdicts.
const NativeProtocol = "agentio.proxy.native.v3"

// Binding is captured from authenticated stream state before policy execution.
// The consumer must not construct it from application routing headers after evaluation.
type Binding struct {
	WorkloadUID string `json:"workloadUID"`
	Scheme      string `json:"scheme"`
	Authority   string `json:"authority"`
	Method      string `json:"method"`
	Path        string `json:"path"`
}

// Decision is an internal, finalized EPE verdict, not a public policy API.
// Only the trusted primary ext_proc response may supply this value.
type Decision struct {
	Protocol     int            `json:"protocol"`
	Binding      Binding        `json:"binding"`
	ProxyURL     string         `json:"proxyURL"`
	ProxyAddress netip.AddrPort `json:"proxyAddress"`
}
