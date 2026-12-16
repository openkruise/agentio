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

package networking

import (
	"bytes"
	"testing"
)

func TestGatewayOmitsNetworkLimits(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, resource := range buildGatewayGraph(t, legacy) {
			for _, unexpected := range []string{
				"envoy_agentio_network_limits", "envoy_agentio_inspection_deadline",
				"agentio.bandwidth", "agentio.connect_concurrency",
				"main_internal_paced", "main_forward_paced",
			} {
				if bytes.Contains(resource.Value.Value, []byte(unexpected)) {
					t.Errorf("legacy=%v: %s contains %q", legacy, resource.Key, unexpected)
				}
			}
		}
	}
}
