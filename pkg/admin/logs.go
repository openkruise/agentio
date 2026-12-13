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
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/openkruise/agentio/pkg/cache"
)

const (
	logBytes   = 512 << 10
	logWindow  = 15 * time.Minute
	maxRecords = 2000
)

type podLogs struct {
	source  podSource
	tail    int64
	maxPods int
	budget  int64
}

type logsReport struct {
	Backend    string       `json:"backend"`
	Candidates []string     `json:"candidates,omitempty"`
	TookMS     int64        `json:"tookMs"`
	Bytes      int64        `json:"bytes"`
	Sampled    bool         `json:"sampled,omitempty"`
	At         time.Time    `json:"at"`
	Window     float64      `json:"window"`
	Tail       int64        `json:"tail"`
	Replicas   []logSource  `json:"replicas"`
	Truncated  bool         `json:"truncated"`
	Records    []requestLog `json:"records"`
}

type logSource struct {
	podTarget
	Error     string `json:"error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Skipped   int    `json:"skipped,omitempty"`
	Count     int    `json:"count"`
	bytes     int64
	records   []requestLog
}

// Only these fields reach the browser. Keep raw log lines, headers, query
// strings, plugin errors and request bodies out of the response.
type requestLog struct {
	At       time.Time   `json:"at"`
	ID       string      `json:"id,omitempty"`
	Workload string      `json:"workload,omitempty"`
	Method   string      `json:"method,omitempty"`
	Host     string      `json:"host,omitempty"`
	Scheme   string      `json:"scheme,omitempty"`
	Path     string      `json:"path,omitempty"`
	Gateway  string      `json:"gateway,omitempty"`
	Code     json.Number `json:"code,omitempty"`
	Duration json.Number `json:"duration,omitempty"`
	Flags    string      `json:"flags,omitempty"`
	EPE      string      `json:"epe,omitempty"`
	Outcome  string      `json:"outcome,omitempty"`
	Actions  []string    `json:"actions,omitempty"`
	Skipped  []string    `json:"skipped,omitempty"`
}

const logTTL = 10 * time.Second

// Serialize cache misses, including distinct selections. A group of readers
// waiting for the same scope reuses the first completed sample.
type logCache struct {
	backend logsBackend
	reading chan struct{}
	reports *cache.Cache[string, logsReport]
}

func newLogCache(backend logsBackend) (*logCache, error) {
	reports, err := cache.NewBuilder[string, logsReport]().WithTTL(logTTL).WithLRU(4).Build()
	if err != nil {
		return nil, err
	}
	return &logCache{backend: backend, reading: make(chan struct{}, 1), reports: reports}, nil
}

func (l *logCache) recent(parent context.Context, replica string) (logsReport, error) {
	if report, ok := l.reports.Get(replica); ok {
		return report, nil
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	select {
	case l.reading <- struct{}{}:
		defer func() { <-l.reading }()
	case <-ctx.Done():
		return logsReport{}, ctx.Err()
	}
	if report, ok := l.reports.Get(replica); ok {
		return report, nil
	}
	report, err := l.backend.recent(ctx, replica)
	if err != nil {
		return logsReport{}, err
	}
	if err := parent.Err(); err != nil {
		return logsReport{}, err
	}
	report.finish()
	l.reports.Set(replica, report)
	return report, nil
}

func (l *podLogs) recent(ctx context.Context, replica string) (logsReport, error) {
	report := logsReport{Backend: "podLogs", At: time.Now(), Window: logWindow.Seconds(), Tail: l.tail}
	targets, err := l.source.targets(ctx, true)
	if err != nil {
		return logsReport{}, err
	}

	for _, t := range targets {
		report.Candidates = append(report.Candidates, t.Name)
	}
	if replica != "" {
		i := slices.Index(report.Candidates, replica)
		if i < 0 {
			return logsReport{}, apierrors.NewBadRequest("replica is not a running Gateway or EPE Pod")
		}
		targets = targets[i : i+1]
	} else if len(targets) > l.maxPods {
		report.Sampled = true
		targets = sampleLogTargets(targets, l.maxPods, int(report.At.UnixNano()/int64(logTTL)))
	}
	limit := min(int64(logBytes), l.budget/int64(max(1, len(targets))))
	report.Replicas = collectPods(
		ctx,
		l.source.slots,
		targets,
		func(ctx context.Context, t podTarget) logSource { return l.read(ctx, t, limit) },
	)
	return report, nil
}

// Alternate components so that many EPE replicas cannot crowd out gateways.
// Rotate the starting position each cache window.
func sampleLogTargets(targets []podTarget, n, window int) []podTarget {
	split := slices.IndexFunc(targets, func(t podTarget) bool { return t.Component == gateway })
	if split < 0 {
		split = len(targets)
	}
	if n == 1 {
		return targets[window%len(targets) : window%len(targets)+1]
	}
	chosen := make([]podTarget, 0, n)
	for i := 0; len(chosen) < n; i++ {
		for _, group := range [][]podTarget{targets[split:], targets[:split]} {
			if i < len(group) && len(chosen) < n {
				chosen = append(chosen, group[(window+i)%len(group)])
			}
		}
	}
	return chosen
}

func (report *logsReport) finish() {
	rows := make([]requestLog, 0)
	for i, r := range report.Replicas {
		report.Bytes += r.bytes
		rows = append(rows, r.records...)
		report.Replicas[i].records = nil
		report.Truncated = report.Truncated || r.Truncated
	}
	rows = joinRequests(rows)
	slices.SortStableFunc(rows, func(a, b requestLog) int { return b.At.Compare(a.At) })
	if len(rows) > maxRecords {
		report.Truncated = true
		rows = rows[:maxRecords]
	}
	report.Records = rows
	report.TookMS = time.Since(report.At).Milliseconds()
}

func (l *podLogs) read(ctx context.Context, t podTarget, limit int64) logSource {
	source := logSource{podTarget: t}
	tail, seconds := l.tail+1, int64(logWindow.Seconds())
	stream, err := l.source.core.Pods(l.source.namespace).GetLogs(t.Name, &v1.PodLogOptions{
		Container:    t.container,
		Timestamps:   true,
		TailLines:    &tail,
		LimitBytes:   &limit,
		SinceSeconds: &seconds,
	}).Stream(ctx)
	if err != nil {
		source.Error = err.Error()
		return source
	}
	data, err := io.ReadAll(io.LimitReader(stream, limit))
	if err = errors.Join(err, stream.Close()); err != nil {
		source.Error = err.Error()
		return source
	}
	source.bytes = int64(len(data))
	source.Truncated = source.bytes == limit
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if int64(len(lines)) > l.tail {
		lines = lines[int64(len(lines))-l.tail:]
		source.Truncated = true
	}
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		row, ok := parseRequest(t, line)
		if !ok {
			source.Skipped++
			continue
		}
		source.records = append(source.records, row)
	}
	source.Count = len(source.records)
	return source
}

func parseRequest(t podTarget, line []byte) (requestLog, bool) {
	stamp, data, ok := bytes.Cut(line, []byte(" "))
	if !ok || len(data) > 16<<10 {
		return requestLog{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, string(stamp))
	if err != nil {
		return requestLog{}, false
	}
	row := requestLog{At: at}
	if t.Component == gateway {
		var msg struct {
			ID        string      `json:"request_id"`
			Namespace string      `json:"workload_namespace"`
			Workload  string      `json:"workload_name"`
			Host      string      `json:"authority_for"`
			SNI       string      `json:"requested_server_name"`
			Flags     string      `json:"response_flags"`
			Code      json.Number `json:"response_code"`
			Duration  json.Number
			Scheme    string
			Method    string
			Path      string
		}
		if json.Unmarshal(data, &msg) != nil || msg.Code == "" {
			return requestLog{}, false
		}
		row.ID, row.Gateway, row.Code, row.Duration = msg.ID, t.Name, msg.Code, msg.Duration
		row.Host, row.Scheme, row.Method, row.Path = cmp.Or(msg.Host, msg.SNI), msg.Scheme, msg.Method, msg.Path
		if msg.Namespace != "" && msg.Workload != "" {
			row.Workload = msg.Namespace + "/" + msg.Workload
		}
		if msg.Flags != "-" {
			row.Flags = msg.Flags
		}
	} else {
		var msg struct {
			Msg       string
			RequestID string
			Pod       string
			Method    string
			Host      string
			Path      string
			Outcome   string
			Actions   []string
			Skipped   []string
		}
		if json.Unmarshal(data, &msg) != nil || msg.Msg != "egress request handled" || msg.Outcome == "" {
			return requestLog{}, false
		}
		row.ID, row.EPE, row.Outcome = msg.RequestID, t.Name, msg.Outcome
		row.Method, row.Host, row.Path = msg.Method, msg.Host, msg.Path
		if msg.Pod != "/" {
			row.Workload = msg.Pod
		}
		row.Actions, row.Skipped = msg.Actions, msg.Skipped
	}
	if row.ID == "-" {
		row.ID = ""
	}
	if i := strings.IndexAny(row.Path, "?#"); i >= 0 {
		row.Path = row.Path[:i]
	}
	if !strings.HasPrefix(row.Path, "/") {
		row.Path = ""
	}
	if strings.ContainsAny(row.Host, "/@?#") {
		row.Host = ""
	}
	return row, true
}

// Only join unambiguous pairs. A reused ID is not proof of a shared request.
func joinRequests(rows []requestLog) []requestLog {
	byID := map[string][]int{}
	for i, row := range rows {
		if row.ID != "" {
			byID[row.ID] = append(byID[row.ID], i)
		}
	}
	for _, pair := range byID {
		if len(pair) != 2 {
			continue
		}
		g, e := &rows[pair[0]], &rows[pair[1]]
		if g.EPE != "" {
			g, e = e, g
		}
		if g.Gateway == "" || e.EPE == "" || g.At.Sub(e.At).Abs() > time.Minute {
			continue
		}
		if g.Workload != "" && e.Workload != "" && g.Workload != e.Workload {
			continue
		}
		g.Workload = cmp.Or(g.Workload, e.Workload)
		g.EPE, g.Outcome, g.Actions, g.Skipped = e.EPE, e.Outcome, e.Actions, e.Skipped
		e.EPE = ""
	}
	return slices.DeleteFunc(rows, func(r requestLog) bool { return r.Gateway == "" && r.EPE == "" })
}
