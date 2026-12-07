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

import (
	"fmt"

	agentsv1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"

	"github.com/openkruise/agentio/pkg/upstreamproxy"
)

// ValidateProxyRule also runs for non-admission sources and before HTTP/TLS
// projection, where an invalid action must never be silently dropped.
func ValidateProxyRule(rule agentsv1alpha1.SecurityRule) error {
	a := rule.Actions
	if a.Proxy == nil {
		return nil
	}
	if a.Bypass || a.Block != nil || (a.TLS != nil && a.TLS.Action != agentsv1alpha1.TLSActionPassthrough) {
		return fmt.Errorf("proxy cannot be combined with block, bypass or TLS Deny")
	}
	_, err := upstreamproxy.Parse(a.Proxy.URL)
	return err
}
