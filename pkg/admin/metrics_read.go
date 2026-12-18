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
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"strings"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	requestMetric  = "istio_requests_total"
	durationMetric = "istio_request_duration_milliseconds"
)

var replicaFields = map[string]map[string]string{
	gateway: {
		requestMetric:                          "requests",
		durationMetric:                         "duration",
		"agentio_gateway_agent_ads_connected":  "xdsConnected",
		"envoy_http_ext_proc_message_timeouts": "extProcTimeouts",
		"envoy_http_ext_proc_streams_failed":   "extProcFailures",
	},
	agentiod: {
		"agentio_xds_connections":         "connections",
		"agentio_compile_failing_objects": "failing",
		"agentio_xds_nacks_total":         "nacks",
		"agentio_xds_pushes_total":        "pushes",
		"agentio_xds_push_failures_total": "pushFailures",
	},
	epe: {
		"agentio_xds_client_connected":   "xdsConnected",
		"epe_profile_stale":              "stale",
		"epe_profile_unenforced":         "unenforced",
		"epe_profile_inputs_unavailable": "unavailable",
		"epe_plugin_calls_total":         "pluginErrors",
		"epe_audit_log_dropped_total":    "dropped",
	},
}

// Envoy exports many unrelated series. Only parse families the workbench uses.
func (r *replicaMetrics) readMetrics(src io.Reader) error {
	const limit = 16 << 20
	input := &io.LimitedReader{R: src, N: limit + 1}
	defer func() { r.bytes = limit + 1 - input.N }()
	scan := bufio.NewScanner(input)
	scan.Buffer(nil, 1<<20)
	var data bytes.Buffer
	fields := replicaFields[r.Component]
	for scan.Scan() {
		line := scan.Text()
		name := strings.TrimPrefix(line, "# TYPE ")
		if end := strings.IndexAny(name, "{ \t"); end >= 0 {
			name = name[:end]
		}
		if fields[name] != "" || (r.Component == gateway && strings.HasPrefix(name, durationMetric+"_")) {
			data.WriteString(line)
			data.WriteByte('\n')
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if input.N == 0 {
		return fmt.Errorf("metrics exceed 16 MiB")
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(&data)
	if err != nil {
		return fmt.Errorf("invalid Prometheus metrics: %w", err)
	}
	return r.summarize(families)
}

func (r *replicaMetrics) summarize(families map[string]*dto.MetricFamily) error {
	r.Values = map[string]float64{}
	for name, field := range replicaFields[r.Component] {
		for _, m := range families[name].GetMetric() {
			if name == durationMetric {
				r.addHistogram(m.GetHistogram())
				continue
			}
			n := m.GetCounter().GetValue() + m.GetGauge().GetValue() + m.GetUntyped().GetValue()
			if math.IsNaN(n) || math.IsInf(n, 0) {
				return fmt.Errorf("invalid value for %s", name)
			}
			if name == requestMetric {
				if r.requests == nil {
					r.requests = map[string]float64{}
				}
				code := metricLabel(m, "response_code")
				if code == "" {
					code = "other"
				}
				r.requests[code] += n
			}
			if field == "pluginErrors" && metricLabel(m, "outcome") != "error" {
				n = 0
			}
			r.Values[field] += n
		}
	}
	if r.requests == nil && r.buckets != nil && r.buckets[math.Inf(1)] == 0 {
		// The gateway omits all zero-value response counters before the first request.
		r.requests = map[string]float64{}
		r.Values["requests"] = 0
	}
	if len(r.Values) == 0 {
		return fmt.Errorf("no supported %s metrics", r.Component)
	}
	return nil
}

func metricLabel(m *dto.Metric, name string) string {
	for _, label := range m.Label {
		if label.GetName() == name {
			return label.GetValue()
		}
	}
	return ""
}

func (r *replicaMetrics) addHistogram(h *dto.Histogram) {
	if h == nil {
		return
	}
	if r.buckets == nil {
		r.buckets = map[float64]float64{}
	}
	for _, b := range h.Bucket {
		if !math.IsInf(b.GetUpperBound(), 1) {
			r.buckets[b.GetUpperBound()] += float64(b.GetCumulativeCount())
		}
	}
	r.buckets[math.Inf(1)] += float64(h.GetSampleCount())
}
