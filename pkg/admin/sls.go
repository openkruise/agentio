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
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun/sign"
)

type slsLogs struct {
	options ObservationOptions
	slots   chan struct{}
}

func (s slsLogs) recent(ctx context.Context, replica string) (logsReport, error) {
	if replica != "" {
		return logsReport{}, apierrors.NewBadRequest("replica selection requires podLogs")
	}
	now := time.Now()
	report := logsReport{Backend: "sls", At: now, Window: logWindow.Seconds(), Tail: min(100, s.options.TailLines)}
	req, err := s.request(ctx, now, report.Tail)
	if err != nil {
		return logsReport{}, err
	}
	body, err := externalRead(req, s.slots, s.options.LogBudget)
	if err != nil {
		return logsReport{}, err
	}
	var response struct {
		Meta struct {
			Progress string
			Limited  int64
			HasSQL   bool
		}
		Data []map[string]string
	}
	if err := json.Unmarshal(body, &response); err != nil || response.Meta.Progress == "" || response.Meta.HasSQL {
		return logsReport{}, errors.New("SLS returned an invalid log search result")
	}
	source := logSource{podTarget: podTarget{Name: s.options.SLSLogstore, Component: "sls"}, bytes: int64(len(body))}
	source.Truncated = !strings.EqualFold(response.Meta.Progress, "complete") || response.Meta.Limited > 0 ||
		int64(len(response.Data)) >= report.Tail
	for _, entry := range response.Data[:min(len(response.Data), int(report.Tail))] {
		row, ok := slsRecord(entry)
		if !ok {
			source.Skipped++
			continue
		}
		source.records = append(source.records, row)
	}
	source.Count = len(source.records)
	report.Replicas = []logSource{source}
	return report, nil
}

func (s slsLogs) request(ctx context.Context, now time.Time, lines int64) (*http.Request, error) {
	o := s.options
	raw, err := os.ReadFile(o.SLSCredentialsFile)
	if err != nil {
		return nil, err
	}
	var credentials sign.Triplet
	if json.Unmarshal(raw, &credentials) != nil || credentials.AccessKeyID == "" || credentials.AccessKeySecret == "" {
		return nil, errors.New("invalid SLS credentials file")
	}
	body, err := json.Marshal(
		map[string]any{
			"from":    now.Add(-logWindow).Unix(),
			"to":      now.Unix(),
			"line":    lines,
			"reverse": true,
			"query":   cmp.Or(o.SLSQuery, "*"),
		},
	)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(o.SLSEndpoint, "/") + "/logstores/" + o.SLSLogstore + "/logs"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	headers := map[string]string{
		"content-type":      "application/json",
		"x-log-bodyrawsize": strconv.Itoa(len(body)),
		"x-log-apiversion":  "0.6.0",
	}
	result, err := sign.SLSV4(
		&sign.RequestSnapshot{
			Method:  req.Method,
			Host:    req.Host,
			Path:    req.URL.EscapedPath(),
			Headers: headers,
			Body:    body,
		},
		credentials,
		o.SLSRegion,
		now,
	)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, h := range result.SetHeaders {
		req.Header.Set(h.Name, h.Value)
	}
	return req, nil
}

// Logtail can retain the JSON line in content or expand it into string fields.
// Both paths go through the same allowlisted parser as Kubernetes logs.
func slsRecord(entry map[string]string) (requestLog, bool) {
	ts, err := strconv.ParseInt(entry["__time__"], 10, 64)
	if err != nil {
		return requestLog{}, false
	}
	stamp := time.Unix(ts, 0).UTC().Format(time.RFC3339Nano) + " "
	pod := cmp.Or(entry["_pod_name_"], entry["__tag__:_pod_name_"], entry["pod_name"], "SLS")
	raw := entry["content"]
	if raw == "" {
		values := map[string]any{}
		for key, value := range entry {
			switch key {
			case "actions", "skipped":
				var list []string
				if json.Unmarshal([]byte(value), &list) != nil {
					return requestLog{}, false
				}
				values[key] = list
			case "duration":
				n, err := strconv.ParseFloat(value, 64)
				if err != nil {
					return requestLog{}, false
				}
				values[key] = n
			default:
				values[key] = value
			}
		}
		data, err := json.Marshal(values)
		if err != nil {
			return requestLog{}, false
		}
		raw = string(data)
	}
	line := []byte(stamp + raw)
	if row, ok := parseRequest(podTarget{Component: epe, Name: pod}, line); ok {
		return row, true
	}
	return parseRequest(podTarget{Component: gateway, Name: pod}, line)
}
