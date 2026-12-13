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
	"cmp"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"

	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun/sign"
)

// ObservationOptions selects independent, opt-in workbench data sources.
type ObservationOptions struct {
	MetricsBackend, LogsBackend                                                       string
	Interval, Retention                                                               time.Duration
	TailLines                                                                         int64
	EPEName                                                                           string
	PortForward                                                                       bool
	MaxLogPods                                                                        int
	LogBudget                                                                         int64
	PrometheusURL, PrometheusTokenFile, PrometheusSelector, PrometheusCredentialsFile string
	SLSEndpoint, SLSRegion, SLSLogstore, SLSQuery, SLSCredentialsFile                 string
}

// BindFlags registers the same options for shared and local workbenches.
func (o *ObservationOptions) BindFlags(f *flag.FlagSet) {
	f.StringVar(&o.MetricsBackend, "metrics-backend", "off", "Metrics source: off, direct or prometheus")
	f.StringVar(&o.LogsBackend, "logs-backend", "off", "Request log source: off, podLogs or sls")
	f.DurationVar(&o.Interval, "metrics-interval", 30*time.Second, "Minimum time between metrics queries")
	f.DurationVar(&o.Retention, "metrics-retention", 15*time.Minute, "In-memory metrics history")
	f.Int64Var(&o.TailLines, "logs-tail-lines", 500, "Maximum recent log lines per Pod (1-2000)")
	f.IntVar(&o.MaxLogPods, "logs-max-pods", 8, "Maximum sampled Gateway and EPE Pods (1-32)")
	f.Int64Var(&o.LogBudget, "logs-max-bytes", 4<<20, "Total log sample byte budget (64 KiB to 16 MiB)")
	f.StringVar(&o.PrometheusURL, "prometheus-url", "", "Prometheus base URL")
	f.StringVar(&o.PrometheusTokenFile, "prometheus-token-file", "", "Prometheus bearer token file (HTTPS only)")
	f.StringVar(
		&o.PrometheusCredentialsFile,
		"prometheus-credentials-file",
		"",
		"ARMS V2 Basic Auth credentials JSON file (HTTPS only)",
	)
	f.StringVar(&o.PrometheusSelector, "prometheus-selector", "", "Additional Prometheus label matchers without braces")
	f.StringVar(&o.SLSEndpoint, "sls-endpoint", "", "HTTPS project endpoint including the SLS project name")
	f.StringVar(&o.SLSRegion, "sls-region", "", "SLS signing region")
	f.StringVar(&o.SLSLogstore, "sls-logstore", "", "SLS Logstore name")
	f.StringVar(&o.SLSQuery, "sls-query", "*", "SLS search expression for Gateway and EPE logs")
	f.StringVar(&o.SLSCredentialsFile, "sls-credentials-file", "", "SLS credentials JSON file")
	f.StringVar(&o.EPEName, "epe-name", "agentio-epe", "EPE app.kubernetes.io/name label")
}

type metricsBackend interface {
	sample(context.Context) (metricsReport, error)
}

type logsBackend interface {
	recent(context.Context, string) (logsReport, error)
}

// ConfigureObservation installs the selected backends before building the handler.
func (s *Server) ConfigureObservation(cfg *rest.Config, o ObservationOptions) error {
	s.epeName = o.EPEName
	if o.MetricsBackend == "off" && o.LogsBackend == "off" {
		return nil
	}
	if s.rootNamespace == "" {
		return fmt.Errorf("observation requires a system namespace")
	}
	src := podSource{namespace: s.rootNamespace, epeName: o.EPEName, slots: make(chan struct{}, 4)}
	if o.MetricsBackend == "direct" || o.LogsBackend == "podLogs" {
		core, err := typedcore.NewForConfig(cfg)
		if err != nil {
			return err
		}
		src.core = core
	}
	if o.MetricsBackend != "off" {
		if err := s.configureMetrics(src, cfg, o); err != nil {
			return err
		}
	}
	if o.LogsBackend != "off" {
		return s.configureLogs(src, o)
	}
	return nil
}

func (s *Server) configureMetrics(src podSource, cfg *rest.Config, o ObservationOptions) error {
	if o.Interval < time.Second || o.Retention < o.Interval || o.Retention/o.Interval > 3600 {
		return fmt.Errorf("metrics interval must be at least 1s and retention must cover 1 to 3600 intervals")
	}
	m := &metricsSampler{
		interval:  o.Interval,
		retention: o.Retention,
		sampling:  make(chan struct{}, 1),
		backend:   o.MetricsBackend,
	}
	switch o.MetricsBackend {
	case "direct":
		d := directMetrics{source: src}
		if o.PortForward {
			d.forward = cfg
		}
		m.collect = d.collect
	case "prometheus":
		if o.PrometheusTokenFile != "" && o.PrometheusCredentialsFile != "" {
			return errors.New("choose either a Prometheus bearer token or ARMS credentials")
		}
		if err := checkEndpoint(o.PrometheusURL, o.PrometheusTokenFile != "" || o.PrometheusCredentialsFile != ""); err != nil {
			return fmt.Errorf("prometheus: %w", err)
		}
		if strings.ContainsAny(o.PrometheusSelector, "{}\r\n") {
			return fmt.Errorf("expected Prometheus label matchers without braces")
		}
		p := prometheusMetrics{options: o, namespace: src.namespace, slots: src.slots}
		m.collect = p.collect
	default:
		return fmt.Errorf("unknown metrics backend %q", o.MetricsBackend)
	}
	s.metrics = m
	return nil
}

func (s *Server) configureLogs(src podSource, o ObservationOptions) error {
	if o.TailLines < 1 || o.TailLines > 2000 {
		return fmt.Errorf("logs tail lines must be between 1 and 2000")
	}
	o.MaxLogPods = cmp.Or(o.MaxLogPods, 8)
	o.LogBudget = cmp.Or(o.LogBudget, 4<<20)
	if o.MaxLogPods < 1 || o.MaxLogPods > 32 || o.LogBudget < 64<<10 || o.LogBudget > 16<<20 {
		return fmt.Errorf("logs require 1-32 Pods and a 64 KiB to 16 MiB budget")
	}
	var reader logsBackend
	switch o.LogsBackend {
	case "podLogs":
		reader = &podLogs{source: src, tail: o.TailLines, maxPods: o.MaxLogPods, budget: o.LogBudget}
	case "sls":
		if err := checkEndpoint(o.SLSEndpoint, true); err != nil {
			return fmt.Errorf("sls: %w", err)
		}
		if o.SLSRegion == "" || o.SLSLogstore == "" || o.SLSCredentialsFile == "" ||
			strings.ContainsAny(o.SLSLogstore, "/?#") ||
			strings.Contains(o.SLSQuery, "|") {
			return fmt.Errorf("SLS requires region, Logstore, credentials file and a search-only query")
		}
		reader = &slsLogs{options: o, slots: src.slots}
	default:
		return fmt.Errorf("unknown logs backend %q", o.LogsBackend)
	}
	cached, err := newLogCache(reader)
	if err != nil {
		return err
	}
	s.logs = cached
	s.logBackend = o.LogsBackend
	return nil
}

// Reread projected Secrets on each uncached request, including STS rotation.
func readAlibabaCredentials(file string) (sign.Triplet, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return sign.Triplet{}, err
	}
	var credentials sign.Triplet
	if json.Unmarshal(raw, &credentials) != nil || credentials.AccessKeyID == "" || credentials.AccessKeySecret == "" {
		return sign.Triplet{}, errors.New("invalid Alibaba Cloud credentials file")
	}
	return credentials, nil
}

// externalRead limits the decoded response, including compressed responses.
// Keep provider error bodies out of the browser.
func externalRead(req *http.Request, slots chan struct{}, limit int64) ([]byte, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	resp, err := scrapeClient.Do(req)
	if err != nil {
		// ARMS query URLs can carry an opaque identifier in the path.
		var transportErr *url.Error
		if errors.As(err, &transportErr) {
			return nil, fmt.Errorf("observation provider: %w", transportErr.Err)
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Join(fmt.Errorf("observation provider HTTP %d", resp.StatusCode), resp.Body.Close())
	}
	var input io.ReadCloser = resp.Body
	// SLS signals a zlib stream using x-log-compresstype rather than
	// HTTP Content-Encoding. Apply the byte budget after decompression.
	if resp.Header.Get("x-log-compresstype") == "gzip" && !resp.Uncompressed {
		decoded, err := zlib.NewReader(resp.Body)
		if err != nil {
			return nil, errors.Join(err, resp.Body.Close())
		}
		input = decoded
	}
	body, err := io.ReadAll(io.LimitReader(input, limit+1))
	if input != resp.Body {
		err = errors.Join(err, input.Close())
	}
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("provider response exceeds %d bytes", limit)
	}
	return body, nil
}

func checkEndpoint(base string, requireTLS bool) error {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && (requireTLS || u.Scheme != "http")) {
		return fmt.Errorf("invalid endpoint, use HTTPS without embedded credentials, query or fragment")
	}
	return nil
}

const (
	gateway  = "gateway"
	epe      = "epe"
	agentiod = "agentiod"
)

type podSource struct {
	core               typedcore.CoreV1Interface
	slots              chan struct{}
	namespace, epeName string
}

type podTarget struct {
	Component          string `json:"component"`
	Name               string `json:"name"`
	container, ip, uid string
	port, restarts     int32
	ready              bool
}

func observationComponent(labels map[string]string, epeName string) (component, container string) {
	switch {
	case labels["gateway.networking.k8s.io/gateway-name"] != "":
		return gateway, "agentio-proxy"
	case epeName != "" && labels["app.kubernetes.io/name"] == epeName:
		return epe, "epe"
	case labels["app"] == "agentiod":
		return agentiod, "discovery"
	}
	return "", ""
}

func (s podSource) targets(ctx context.Context, logs bool) ([]podTarget, error) {
	pods, err := s.core.Pods(s.namespace).List(ctx, metav1.ListOptions{FieldSelector: "status.phase=Running"})
	if err != nil {
		return nil, err
	}
	var targets []podTarget
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		target := podTarget{Name: p.Name, ip: p.Status.PodIP, uid: string(p.UID), ready: readyPod(*p)}
		target.Component, target.container = observationComponent(p.Labels, s.epeName)
		if target.Component == "" || (logs && target.Component == agentiod) {
			continue
		}
		port := "metrics"
		if target.Component == agentiod {
			port = "http-monitoring"
		}
		for _, c := range p.Spec.Containers {
			if c.Name != target.container {
				continue
			}
			for _, cp := range c.Ports {
				if cp.Name == port {
					target.port = cp.ContainerPort
				}
			}
			for _, st := range p.Status.ContainerStatuses {
				if st.Name == c.Name {
					target.restarts = st.RestartCount
				}
			}
			targets = append(targets, target)
		}
	}
	slices.SortFunc(targets, func(a, b podTarget) int {
		return cmp.Or(cmp.Compare(a.Component, b.Component), cmp.Compare(a.Name, b.Name))
	})
	return targets, nil
}

// Keep fan-out bounded and preserve a result for each Pod, including failures.
func collectPods[T any](
	ctx context.Context,
	slots chan struct{},
	targets []podTarget,
	collect func(context.Context, podTarget) T,
) []T {
	results := make([]T, len(targets))
	var group sync.WaitGroup
	for i, target := range targets {
		slots <- struct{}{}
		group.Go(func() {
			child, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			results[i] = collect(child, target)
			<-slots
		})
	}
	group.Wait()
	return results
}
