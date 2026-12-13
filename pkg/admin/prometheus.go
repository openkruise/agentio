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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/model"
)

type prometheusMetrics struct {
	options   ObservationOptions
	namespace string
	slots     chan struct{}
}

func (p prometheusMetrics) collect(ctx context.Context, report *metricsReport) error {
	var names []string
	for _, fields := range replicaFields {
		for metric := range fields {
			if metric == durationMetric {
				metric += "_bucket"
			}
			names = append(names, metric)
		}
	}
	slices.Sort(names)
	selector := fmt.Sprintf(`namespace=%q,pod!=""`, p.namespace)
	if p.options.PrometheusSelector != "" {
		selector += "," + p.options.PrometheusSelector
	}
	// Query raw samples. Some PromQL providers evaluate timestamp() at query
	// time, which makes a repeated scrape look like a new measurement.
	window := prometheusWindow(p.options.Interval)
	query := fmt.Sprintf(`{__name__=~%q,%s}[%ds]`, strings.Join(names, "|"), selector, int(window.Seconds()))
	q := url.Values{"query": {query}, "timeout": {"10s"}}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		strings.TrimRight(p.options.PrometheusURL, "/")+"/api/v1/query?"+q.Encode(),
		nil,
	)
	if err != nil {
		return err
	}
	if file := p.options.PrometheusCredentialsFile; file != "" {
		c, err := readAlibabaCredentials(file)
		if err != nil {
			return err
		}
		password := c.AccessKeySecret
		if c.SecurityToken != "" {
			password += "$" + c.SecurityToken
		}
		req.SetBasicAuth(c.AccessKeyID, password)
	} else if file := p.options.PrometheusTokenFile; file != "" {
		token, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(token)) == "" {
			return errors.New("empty Prometheus token file")
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	body, err := externalRead(req, p.slots, 16<<20)
	if err != nil {
		return err
	}
	report.Bytes = int64(len(body))
	return parsePrometheus(body, report)
}

func prometheusWindow(interval time.Duration) time.Duration {
	return min(5*time.Minute, max(time.Minute, 3*interval))
}

// Use the same cumulative counters and classic buckets as direct scrapes.
// This also gives system checks the same reset and missing-sample behavior.
func parsePrometheus(body []byte, report *metricsReport) error {
	var response struct {
		Status   string
		Warnings []string
		Data     struct {
			ResultType string
			Result     model.Matrix
		}
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return errors.New("invalid Prometheus response")
	}
	if response.Status != "success" || response.Data.ResultType != "matrix" || response.Data.Result == nil ||
		len(response.Warnings) > 0 {
		return errors.New("incomplete Prometheus query, check the selector and upstream warnings")
	}
	return report.mergePrometheus(response.Data.Result)
}

func (report *metricsReport) mergePrometheus(series model.Matrix) error {
	pods := map[string]*replicaMetrics{}
	for _, stream := range series {
		if stream == nil || stream.Metric["pod"] == "" || len(stream.Values) == 0 {
			return errors.New("Prometheus series missing pod label or samples")
		}
		last := stream.Values[len(stream.Values)-1]
		sample := &model.Sample{Metric: stream.Metric, Value: last.Value, Timestamp: last.Timestamp}
		name := string(sample.Metric[model.MetricNameLabel])
		if name == durationMetric+"_bucket" {
			name = durationMetric
		}
		for component, fields := range replicaFields {
			field, ok := fields[name]
			if !ok {
				continue
			}
			pod := string(sample.Metric["pod"])
			id := component + "/" + pod
			r := pods[id]
			if r == nil {
				r = &replicaMetrics{
					podTarget: podTarget{Component: component, Name: pod, uid: id},
					Values:    map[string]float64{},
				}
				pods[id] = r
			}
			if name == requestMetric && last.Timestamp.Time().After(r.scrapedAt) {
				r.scrapedAt = last.Timestamp.Time()
			}
			if err := r.addPrometheus(field, sample); err != nil {
				return err
			}
		}
	}
	report.Replicas = make([]replicaMetrics, 0, len(pods))
	for _, r := range pods {
		if n, ok := r.buckets[math.Inf(1)]; r.requests == nil && ok && n == 0 {
			r.requests = map[string]float64{}
			r.Values["requests"] = 0
		}
		if r.scrapedAt.After(report.trafficAt) {
			report.trafficAt = r.scrapedAt
		}
		report.Replicas = append(report.Replicas, *r)
	}
	slices.SortFunc(report.Replicas, func(a, b replicaMetrics) int { return strings.Compare(a.uid, b.uid) })
	report.Discovered = len(pods)
	return nil
}

func (r *replicaMetrics) addPrometheus(field string, sample *model.Sample) error {
	value := float64(sample.Value)
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return fmt.Errorf("invalid Prometheus value for %s", field)
	}
	switch field {
	case "duration":
		bound, err := strconv.ParseFloat(string(sample.Metric["le"]), 64)
		if err != nil || math.IsNaN(bound) {
			return errors.New("invalid Prometheus histogram bucket")
		}
		if r.buckets == nil {
			r.buckets = map[float64]float64{}
		}
		r.buckets[bound] += value
		return nil
	case "requests":
		if r.requests == nil {
			r.requests = map[string]float64{}
		}
		code := string(sample.Metric["response_code"])
		if code == "" {
			code = "other"
		}
		r.requests[code] += value
	case "pluginErrors":
		if sample.Metric["outcome"] != "error" {
			value = 0
		}
	}
	r.Values[field] += value
	return nil
}
