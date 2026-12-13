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
	"context"
	"flag"
	"fmt"
	"slices"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

// ObservationOptions selects independent, opt-in workbench data sources.
type ObservationOptions struct {
	MetricsBackend, LogsBackend string
	Interval, Retention         time.Duration
	TailLines                   int64
	EPEName                     string
	PortForward                 bool
}

// BindFlags registers the same options for shared and local workbenches.
func (o *ObservationOptions) BindFlags(f *flag.FlagSet) {
	f.StringVar(&o.MetricsBackend, "metrics-backend", "off", "Metrics source: off or direct")
	f.StringVar(&o.LogsBackend, "logs-backend", "off", "Request log source: off or podLogs")
	f.DurationVar(&o.Interval, "metrics-interval", 15*time.Second, "Minimum time between direct scrapes")
	f.DurationVar(&o.Retention, "metrics-retention", 15*time.Minute, "In-memory metrics history")
	f.Int64Var(&o.TailLines, "logs-tail-lines", 500, "Maximum recent log lines per Pod (1-2000)")
	f.StringVar(&o.EPEName, "epe-name", "agentio-epe", "EPE app.kubernetes.io/name label")
}

type metricsBackend interface {
	sample(context.Context) (metricsReport, error)
}

type logsBackend interface {
	recent(context.Context) (logsReport, error)
}

// ConfigureObservation installs the selected backends before building the handler.
func (s *Server) ConfigureObservation(cfg *rest.Config, o ObservationOptions) error {
	if o.MetricsBackend != "off" && o.MetricsBackend != "direct" {
		return fmt.Errorf("unknown metrics backend %q", o.MetricsBackend)
	}
	if o.LogsBackend != "off" && o.LogsBackend != "podLogs" {
		return fmt.Errorf("unknown logs backend %q", o.LogsBackend)
	}
	s.epeName = o.EPEName
	if o.MetricsBackend == "off" && o.LogsBackend == "off" {
		return nil
	}
	if s.rootNamespace == "" {
		return fmt.Errorf("observation requires a system namespace")
	}
	core, err := typedcore.NewForConfig(cfg)
	if err != nil {
		return err
	}
	src := podSource{core: core, namespace: s.rootNamespace, epeName: o.EPEName}
	if o.MetricsBackend == "direct" {
		if o.Interval < time.Second || o.Retention < o.Interval || o.Retention/o.Interval > 3600 {
			return fmt.Errorf("metrics interval must be at least 1s and retention must cover 1 to 3600 intervals")
		}
		m := &directMetrics{source: src, interval: o.Interval, retention: o.Retention, sampling: make(chan struct{}, 1)}
		if o.PortForward {
			m.forward = cfg
		}
		s.metrics = m
	}
	if o.LogsBackend == "podLogs" {
		if o.TailLines < 1 || o.TailLines > 2000 {
			return fmt.Errorf("logs tail lines must be between 1 and 2000")
		}
		s.logs = &podLogs{source: src, tail: o.TailLines}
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
func collectPods[T any](ctx context.Context, targets []podTarget, collect func(context.Context, podTarget) T) []T {
	results := make([]T, len(targets))
	var group sync.WaitGroup
	slots := make(chan struct{}, 4)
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
