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

// Package engine evaluates rules in policy order and actions within each
// rule in registration order. It owns request and response body continuation,
// the per-phase evaluation budget, the per-invocation metrics wrapper,
// failure-policy reduction, and net-effect mutation folding. It knows the
// filter contract and nothing else — no policy API, no ext_proc protos;
// assembly lives in pkg/wiring.
//
// # Phase subscription and body continuation
//
// Envoy accepts mode_override on header replies. Filters declare response
// subscriptions through filter.Registration.Subscribes so the request-headers
// reply can enable response headers before any request body arrives.
//
// Request headers register body callbacks in order. A terminal proxy or bypass
// keeps callbacks already registered and bounds response processing to the
// filters reached during the header walk. Proxy selection stays pending until
// the callbacks finish. A body denial discards all pending mutations.
//
// Invocation errors are resolved through the registration's FailurePolicy.
// FailOpen records and skips the failed invocation. FailClosed returns a local
// 500 blocked result without an engine error. Contract and protocol faults stay
// on the error channel for the ext_proc adapter and Envoy failure mode.
package engine
