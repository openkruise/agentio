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
	"fmt"
	"net/http"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func (s *Server) readiness(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	var pods analysisCheck
	if err := s.checkComponents(ctx, &pods); err != nil {
		return nil, err
	}
	return map[string]any{"at": time.Now().UTC(), "components": pods.Components}, nil
}

func (s *Server) checkComponents(ctx context.Context, c *analysisCheck) error {
	if s.rootNamespace == "" {
		return fmt.Errorf("system namespace is not configured")
	}
	pods := s.client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(s.rootNamespace)
	c.Components = make(map[string]*podReadiness)
	err := visitResources(ctx, pods, 500, func(obj *unstructured.Unstructured) error {
		if obj.GetDeletionTimestamp() != nil {
			return nil
		}
		labels := obj.GetLabels()
		component, container := observationComponent(labels, s.epeName)
		switch labels["app.kubernetes.io/name"] {
		case "agentio-cni":
			component, container = "cni", "install-cni"
		case "ztunnel":
			component, container = "ztunnel", "ztunnel"
		case "agentio-admin":
			component, container = "admin", "workbench"
		}
		if component == "" {
			return nil
		}
		var pod corev1.Pod
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &pod); err != nil {
			return fmt.Errorf("%s: %w", obj.GetName(), err)
		}
		if !slices.ContainsFunc(pod.Spec.Containers, func(v corev1.Container) bool { return v.Name == container }) {
			return nil
		}
		c.Count++
		if c.Components[component] == nil {
			c.Components[component] = &podReadiness{}
		}
		stats := c.Components[component]
		stats.Total++
		if readyPod(pod) {
			stats.Ready++
		} else {
			c.checkUnready(&pod)
		}
		return nil
	})
	if err == nil && c.Components[agentiod] == nil {
		c.add(warning("AgentiodMissing"), agentiod, "app=agentiod · 0")
	}
	return err
}

func (c *analysisCheck) checkUnready(pod *corev1.Pod) {
	status := pod.Status
	if status.Phase == corev1.PodFailed {
		c.add(problem("PodFailed"), pod.Name, "Failed · "+status.Reason+" "+status.Message)
		return
	}
	for _, group := range [][]corev1.ContainerStatus{status.InitContainerStatuses, status.ContainerStatuses} {
		for _, container := range group {
			if wait := container.State.Waiting; wait != nil {
				switch wait.Reason {
				case "CrashLoopBackOff",
					"ImagePullBackOff",
					"ErrImagePull",
					"CreateContainerConfigError",
					"CreateContainerError":
					c.add(problem("ContainerBlocked"), pod.Name, container.Name+" · "+wait.Reason+" "+wait.Message)
					return
				}
			}
		}
	}
	for _, cond := range status.Conditions {
		if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
			c.add(warning("SchedulingPending"), pod.Name, cond.Reason+" "+cond.Message)
			return
		}
	}
	c.add(warning("PodUnready"), pod.Name, string(status.Phase)+" · Ready≠True")
}
