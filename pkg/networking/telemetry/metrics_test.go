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

package telemetry

import (
	"testing"
	"time"

	dynamicfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestMetricsFilterSelection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		config    metricConfig
		selection string
		disabled  bool
		invalid   bool
	}{
		{name: "defaults"},
		{name: "disabled", config: metricConfig{Disabled: true}, disabled: true},
		{name: "requests", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_DURATION", Disabled: true}}}, selection: "requests"},
		{name: "duration", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_COUNT", Disabled: true}}}, selection: "duration"},
		{name: "both disabled", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_COUNT", Disabled: true}, {Name: "REQUEST_DURATION", Disabled: true}}}, disabled: true},
		{name: "unsupported metrics ignored", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_SIZE"}, {Name: "TCP_RECEIVED_BYTES", Disabled: true}}}},
		{name: "legacy tag removals", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_COUNT", Tags: []tagOverride{{Name: "source_workload", Remove: true}, {Name: "request_protocol", Remove: true}, {Name: "grpc_response_status", Remove: true}}}}}},
		{name: "unsupported tag", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_COUNT", Tags: []tagOverride{{Name: "tenant", Value: "x"}}}}}, invalid: true},
		{name: "required response flags", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_DURATION", Tags: []tagOverride{{Name: "response_flags", Remove: true}}}}}, invalid: true},
		{name: "required response code", config: metricConfig{Overrides: []metricsOverride{{Name: "REQUEST_COUNT", Tags: []tagOverride{{Name: "response_code", Remove: true}}}}}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// reportingInterval is TCP-specific; it does not schedule HTTP observations.
			interval := time.Microsecond
			filter, err := buildMetricsFilter(
				metricsConfig{ServerMetrics: tc.config, ReportingInterval: &interval},
			)
			if (err != nil) != tc.invalid {
				t.Fatalf("error = %v", err)
			}
			if tc.invalid {
				return
			}
			if (filter == nil) != tc.disabled {
				t.Fatalf("filter = %v", filter)
			}
			if filter == nil {
				return
			}
			config := &dynamicfilterv3.DynamicModuleFilter{}
			if err := filter.GetTypedConfig().UnmarshalTo(config); err != nil {
				t.Fatal(err)
			}
			if err := config.ValidateAll(); err != nil {
				t.Fatal(err)
			}
			selection := &wrapperspb.StringValue{}
			if err := config.FilterConfig.UnmarshalTo(selection); err != nil {
				t.Fatal(err)
			}
			modulePath := config.DynamicModuleConfig.GetModule().GetLocal().GetFilename()
			if filter.Name != "envoy.filters.http.dynamic_modules" ||
				config.DynamicModuleConfig.Name != "agentio_gateway_metrics" ||
				config.DynamicModuleConfig.MetricsNamespace != "agentio_gateway" ||
				modulePath != "/usr/local/lib/libagentio_gateway_metrics.so" ||
				config.FilterName != "agentio_gateway_metrics" ||
				selection.Value != tc.selection {
				t.Fatal(config)
			}
		})
	}
}
