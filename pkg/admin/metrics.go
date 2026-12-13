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
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"k8s.io/client-go/rest"
)

type directMetrics struct {
	source              podSource
	interval, retention time.Duration
	forward             *rest.Config

	sampling chan struct{}
	last     metricsReport
}

type metricsReport struct {
	At         time.Time        `json:"at"`
	Interval   float64          `json:"interval"`
	Retention  float64          `json:"retention"`
	Local      bool             `json:"local"`
	Discovered int              `json:"discovered"`
	Replicas   []replicaMetrics `json:"replicas"`
	History    []trafficPoint   `json:"history"`
}

type replicaMetrics struct {
	podTarget
	Error    string             `json:"error,omitempty"`
	Values   map[string]float64 `json:"values,omitempty"`
	previous map[string]float64
	requests map[string]float64
	buckets  map[float64]float64
}

type trafficPoint struct {
	At           time.Time          `json:"at"`
	Seconds      float64            `json:"seconds"`
	Gateways     int                `json:"gateways"`
	Contributing int                `json:"contributing"`
	Codes        map[string]float64 `json:"codes"`
	P99          *float64           `json:"p99"`
}

// Visible overview tabs drive sampling. Concurrent readers share an immutable
// report and only the most recent per-Pod counters are retained.
func (d *directMetrics) sample(parent context.Context) (metricsReport, error) {
	select {
	case d.sampling <- struct{}{}:
		defer func() { <-d.sampling }()
	case <-parent.Done():
		return metricsReport{}, parent.Err()
	}
	if time.Since(d.last.At) < d.interval {
		return d.last, nil
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	targets, err := d.source.targets(ctx, false)
	if err != nil {
		return metricsReport{}, err
	}
	report := metricsReport{
		At: time.Now(), Interval: d.interval.Seconds(), Retention: d.retention.Seconds(),
		Local: d.forward != nil, Discovered: len(targets),
	}
	if report.Local {
		selected := map[string]bool{}
		targets = slices.DeleteFunc(targets, func(t podTarget) bool {
			if !t.ready || selected[t.Component] {
				return true
			}
			selected[t.Component] = true
			return false
		})
	}
	report.Replicas = collectPods(ctx, targets, d.scrape)
	// Keep successful replicas when the scrape budget expires, but never
	// publish a report interrupted by a disconnected reader.
	if err := parent.Err(); err != nil {
		return metricsReport{}, err
	}
	previous := d.last.Replicas
	if report.At.Sub(d.last.At) > 3*d.interval {
		previous = nil
	}
	point := traffic(report.At, report.At.Sub(d.last.At), previous, report.Replicas)
	for _, p := range d.last.History {
		if report.At.Sub(p.At) < d.retention {
			report.History = append(report.History, p)
		}
	}
	report.History = append(report.History, point)
	d.last = report
	return report, nil
}

var scrapeClient = http.Client{
	Transport:     &http.Transport{IdleConnTimeout: 90 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (d *directMetrics) scrape(ctx context.Context, t podTarget) replicaMetrics {
	replica := replicaMetrics{podTarget: t}
	if err := d.fetch(ctx, &replica); err != nil {
		replica.Error = err.Error()
	}
	return replica
}

func (d *directMetrics) fetch(ctx context.Context, r *replicaMetrics) error {
	if r.port == 0 || r.ip == "" {
		return fmt.Errorf("missing Pod IP or monitoring port")
	}
	base := "http://" + net.JoinHostPort(r.ip, strconv.Itoa(int(r.port)))
	if d.forward != nil {
		local, _, err := forwardPod(ctx, ctx, d.forward, d.source.core, d.source.namespace, r.Name, r.port)
		if err != nil {
			return err
		}
		base = local
	}
	path := "/metrics"
	if r.Component == gateway {
		path = "/stats/prometheus"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/plain; version=0.0.4")
	resp, err := scrapeClient.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return errors.Join(fmt.Errorf("metrics HTTP %d", resp.StatusCode), resp.Body.Close())
	}
	return errors.Join(r.readMetrics(resp.Body), resp.Body.Close())
}

func traffic(at time.Time, elapsed time.Duration, previous, current []replicaMetrics) trafficPoint {
	p := trafficPoint{At: at}
	old := make(map[string]replicaMetrics)
	for _, r := range previous {
		old[r.uid] = r
	}
	for i := range current {
		r := &current[i]
		before := old[r.uid]
		if before.Error == "" && before.restarts == r.restarts {
			r.previous = before.Values
		}
	}
	buckets := map[float64]float64{}
	complete := true
	for _, r := range current {
		if r.Component != gateway {
			continue
		}
		p.Gateways++
		before := old[r.uid]
		if r.Error != "" || before.Error != "" || r.restarts != before.restarts ||
			!continuous(before.requests, r.requests) {
			continue
		}
		if p.Codes == nil {
			p.Codes = map[string]float64{}
		}
		p.Contributing++
		p.Seconds = elapsed.Seconds()
		for code, n := range r.requests {
			p.Codes[code] += n - before.requests[code]
		}
		if !continuous(before.buckets, r.buckets) || len(before.buckets) != len(r.buckets) {
			complete = false
			continue
		}
		for bound, n := range r.buckets {
			if _, ok := buckets[bound]; p.Contributing > 1 && !ok {
				complete = false
			}
			buckets[bound] += n - before.buckets[bound]
		}
		if len(r.buckets) != len(buckets) {
			complete = false
		}
	}
	if complete {
		p.P99 = histogramP99(buckets)
	}
	return p
}

// New response codes can start at zero, but a disappearing or decreasing
// counter invalidates this replica's interval.
func continuous[K comparable](before, after map[K]float64) bool {
	if before == nil || after == nil {
		return false
	}
	for key, n := range before {
		if v, ok := after[key]; !ok || v < n {
			return false
		}
	}
	return true
}

// Classic cumulative buckets, in milliseconds. Interpolate only inside finite
// buckets. The open-ended bucket can only establish a lower bound.
func histogramP99(buckets map[float64]float64) *float64 {
	count := buckets[math.Inf(1)]
	if count == 0 {
		return nil
	}
	rank := count * .99
	var lower, prev float64
	for _, upper := range slices.Sorted(maps.Keys(buckets)) {
		if math.IsInf(upper, 1) {
			break
		}
		n := buckets[upper]
		if n < prev || n > count {
			return nil
		}
		if n >= rank {
			q := lower + (upper-lower)*(rank-prev)/(n-prev)
			return &q
		}
		lower, prev = upper, n
	}
	return nil
}
