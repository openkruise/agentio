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
package httpcallout

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
)

func requestHeaders(req httpreq.HTTPRequest, cfg HeadersConfig) *ext.HttpHeaders {
	headers := &core.HeaderMap{}
	for _, field := range []struct {
		name  string
		value string
	}{
		{":method", req.Method},
		{":scheme", req.Scheme},
		{":authority", cmp.Or(req.Headers[":authority"], req.Headers["host"])},
		{":path", req.Headers[":path"]},
	} {
		if field.value != "" {
			appendHeader(headers, field.name, field.value)
		}
	}
	appendOrdinaryHeaders(headers, cfg, req.Headers, req.EarlierHeaderValues)
	return &ext.HttpHeaders{Headers: headers, EndOfStream: req.EndOfStream}
}

func responseHeaders(resp httpreq.HTTPResponse, cfg HeadersConfig) *ext.HttpHeaders {
	headers := &core.HeaderMap{}
	if resp.Status != 0 {
		appendHeader(headers, ":status", strconv.Itoa(resp.Status))
	}
	appendOrdinaryHeaders(headers, cfg, resp.Headers, resp.EarlierHeaderValues)
	return &ext.HttpHeaders{Headers: headers, EndOfStream: resp.EndOfStream}
}

func appendHeader(out *core.HeaderMap, key, value string) {
	out.Headers = append(out.Headers, &core.HeaderValue{Key: key, RawValue: []byte(value)})
}

// Values for a repeated name retain their original order.
func appendOrdinaryHeaders(
	out *core.HeaderMap,
	cfg HeadersConfig,
	values map[string]string,
	earlier map[string][]string,
) {
	var names []string
	switch cfg.Mode {
	case HeaderModeAllowlist:
		names = cfg.Allowlist
	case HeaderModeAll, HeaderModeDenylist:
		names = slices.Sorted(maps.Keys(values))
	default:
		return
	}
	denied := make(map[string]struct{}, len(cfg.Denylist))
	for _, key := range cfg.Denylist {
		denied[key] = struct{}{}
	}
	for _, key := range names {
		if _, excluded := denied[key]; excluded || strings.HasPrefix(key, ":") {
			continue
		}
		last, present := values[key]
		if !present {
			continue
		}
		for _, v := range earlier[key] {
			appendHeader(out, key, v)
		}
		appendHeader(out, key, last)
	}
}

// callerMetadata exposes the public workload, sandbox and source fields.
func callerMetadata(caller subject.Subject) (*core.Metadata, error) {
	workload := map[string]any{}
	if caller.Workload.Name != "" {
		workload["name"] = caller.Workload.Name
	}
	if caller.Workload.Namespace != "" {
		workload["namespace"] = caller.Workload.Namespace
	}
	if len(caller.Workload.Labels) != 0 {
		labels := make(map[string]any, len(caller.Workload.Labels))
		for k, v := range caller.Workload.Labels {
			labels[k] = v
		}
		workload["labels"] = labels
	}
	subjectFields := map[string]any{}
	if len(workload) != 0 {
		subjectFields["workload"] = workload
	}
	if caller.Sandbox != nil && caller.Sandbox.UID != "" {
		subjectFields["sandbox"] = map[string]any{"uid": caller.Sandbox.UID}
	}
	fields := map[string]any{}
	if len(subjectFields) != 0 {
		fields["subject"] = subjectFields
	}
	if caller.Workload.IP != "" {
		fields["source"] = map[string]any{"address": caller.Workload.IP}
	}
	if len(fields) == 0 {
		return nil, nil
	}
	m, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, err
	}
	return &core.Metadata{FilterMetadata: map[string]*structpb.Struct{"agentio.callout": m}}, nil
}
