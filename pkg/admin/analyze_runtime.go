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

package admin

import (
	"context"
	"fmt"
)

type measurement int

const (
	positive measurement = iota
	disconnected
	increased
)

// Each metric key has one meaning across the collectors in metrics_read.go.
// A cumulative counter is actionable only after observing an increase on the
// same container. The first sample and resets only establish a baseline.
var runtimeRules = []struct {
	field string
	when  measurement
	issue diagnostic
}{
	{"nacks", increased, problem("XDSRejected")},
	{"pushFailures", increased, warning("XDSPushFailed")},
	{"xdsConnected", disconnected, problem("XDSDisconnected")},
	{"extProcTimeouts", increased, warning("ExtProcTimeout")},
	{"extProcFailures", increased, warning("ExtProcStreamFailed")},
	{"pluginErrors", increased, warning("EPEPluginError")},
	{"stale", positive, warning("EPEStale")},
	{"unenforced", positive, problem("EPEUnenforced")},
	{"unavailable", positive, warning("EPEInputsMissing")},
}

func (s *Server) checkRuntime(ctx context.Context, c *analysisCheck) error {
	if s.metrics == nil {
		c.Skipped = "metricsOff"
		return nil
	}
	report, err := s.metrics.sample(ctx)
	if err != nil {
		return err
	}
	if len(report.Replicas) == 0 {
		c.Skipped = "noMetricPods"
		return nil
	}
	return c.runtimeSignals(report)
}

func (c *analysisCheck) runtimeSignals(report metricsReport) error {
	var first error
	var controllers, observed, clients int
	var connections float64
	for _, replica := range report.Replicas {
		if replica.Error != "" {
			if first == nil {
				first = fmt.Errorf("%s: %s", replica.Name, replica.Error)
			}
			continue
		}
		if replica.Component == agentiod {
			controllers++
			if n, ok := replica.Values["connections"]; ok {
				observed++
				connections += n
			}
		} else {
			clients++
		}
		if c.checkReplica(replica) {
			c.Count++
		}
	}
	// A single idle controller is normal for multiple replicas or a separate policy pool.
	if first == nil && !report.Local && observed == controllers && controllers > 0 && clients > 0 && connections == 0 {
		c.add(
			warning("NoXDSClients"),
			agentiod,
			fmt.Sprintf("agentio_xds_connections = 0 · agentiod × %d", controllers),
		)
	}
	if c.Count == 0 && first == nil {
		c.Skipped = "noRuntimeSignals"
	}
	if report.Local {
		c.Notes = append(c.Notes, "sampledRuntime")
	}
	if c.Count < len(report.Replicas) && c.Count > 0 {
		c.Notes = append(c.Notes, "partialRuntime")
	}
	return first
}

func (c *analysisCheck) checkReplica(r replicaMetrics) bool {
	_, checked := r.Values["connections"]
	for _, rule := range runtimeRules {
		n, ok := r.Values[rule.field]
		if !ok {
			continue
		}
		switch rule.when {
		case positive:
			checked = true
			if n > 0 {
				c.add(rule.issue, r.Name, fmt.Sprintf("%s · %s = %.0f", r.Component, rule.field, n))
			}
		case disconnected:
			checked = true
			if n == 0 {
				c.add(rule.issue, r.Name, r.Component+" · xDS connected=0")
			}
		case increased:
			before, valid := r.previous[rule.field]
			if !valid || n < before {
				if len(c.Notes) == 0 {
					c.Notes = append(c.Notes, "counterBaseline")
				}
				continue
			}
			checked = true
			if n > before {
				c.add(rule.issue, r.Name, fmt.Sprintf("%s · %s %.0f → %.0f", r.Component, rule.field, before, n))
			}
		}
	}
	return checked
}
