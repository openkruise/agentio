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
)

const (
	logBytes   = 512 << 10
	logWindow  = 15 * time.Minute
	maxRecords = 2000
)

type podLogs struct {
	source podSource
	tail   int64
}

type logsReport struct {
	At        time.Time    `json:"at"`
	Window    float64      `json:"window"`
	Tail      int64        `json:"tail"`
	Replicas  []logSource  `json:"replicas"`
	Truncated bool         `json:"truncated"`
	Records   []requestLog `json:"records"`
}

type logSource struct {
	podTarget
	Error     string `json:"error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Skipped   int    `json:"skipped,omitempty"`
	Count     int    `json:"count"`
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

func (l *podLogs) recent(ctx context.Context) (logsReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	targets, err := l.source.targets(ctx, true)
	if err != nil {
		return logsReport{}, err
	}
	report := logsReport{At: time.Now(), Window: logWindow.Seconds(), Tail: l.tail}
	report.Replicas = collectPods(ctx, targets, l.read)
	rows := make([]requestLog, 0)
	for i, r := range report.Replicas {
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
	return report, nil
}

func (l *podLogs) read(ctx context.Context, t podTarget) logSource {
	source := logSource{podTarget: t}
	tail, limit, seconds := l.tail+1, int64(logBytes), int64(logWindow.Seconds())
	stream, err := l.source.core.Pods(l.source.namespace).GetLogs(t.Name, &v1.PodLogOptions{
		Container: t.container, Timestamps: true, TailLines: &tail, LimitBytes: &limit, SinceSeconds: &seconds,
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
	source.Truncated = len(data) == logBytes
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
			ID                   string      `json:"request_id"`
			Namespace            string      `json:"workload_namespace"`
			Workload             string      `json:"workload_name"`
			Host                 string      `json:"authority_for"`
			SNI                  string      `json:"requested_server_name"`
			Flags                string      `json:"response_flags"`
			Code                 json.Number `json:"response_code"`
			Duration             json.Number
			Scheme, Method, Path string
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
			Msg, RequestID, Pod, Method, Host, Path, Outcome string
			Actions, Skipped                                 []string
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
