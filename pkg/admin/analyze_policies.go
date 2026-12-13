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
	"slices"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type labelSource = analysisInput[[]labels.Set]

func (s *Server) podLabels(ctx context.Context, ns string) ([]labels.Set, error) {
	pods := s.metadata.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	opts := metav1.ListOptions{Limit: 1000}
	var sets []labels.Set
	for {
		page, err := pods.List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for i := range page.Items {
			p := &page.Items[i]
			if p.DeletionTimestamp == nil {
				sets = append(sets, p.Labels)
			}
		}
		opts.Continue = page.GetContinue()
		if opts.Continue == "" {
			return sets, nil
		}
	}
}

// Run each policy analyzer on the same object before discarding the page.
// A denied Pod list must not prevent controller status and rule checks.
func (s *Server) checkPolicies(
	ctx context.Context,
	c *analysisCheck,
	t resourceType,
	scope string,
	workloads, global labelSource,
) error {
	targets := selectorCheck{pods: workloads, cache: make(map[string]bool)}
	if t.Kind == "TrafficPolicy" && scope == s.rootNamespace {
		targets.baseline = global
	}
	rules := []func(*analysisCheck, *unstructured.Unstructured) error{
		(*analysisCheck).checkConditions, targets.check, checkRuleOrder,
	}
	client := s.client.Resource(t.gvr()).Namespace(scope)
	return visitResources(ctx, client, 1500, func(obj *unstructured.Unstructured) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, rule := range rules {
			if err := rule(c, obj); err != nil {
				return err
			}
		}
		c.Count++
		return nil
	})
}

type selectorCheck struct {
	pods     labelSource
	baseline labelSource
	cache    map[string]bool
}

func (r *selectorCheck) check(c *analysisCheck, obj *unstructured.Unstructured) error {
	raw, ok, err := unstructured.NestedFieldNoCopy(obj.Object, "spec", "selector")
	if err != nil || !ok {
		return err
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: invalid selector", obj.GetName())
	}
	var spec metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(m, &spec); err != nil {
		return err
	}
	selector, err := metav1.LabelSelectorAsSelector(&spec)
	if err != nil {
		c.add(problem("InvalidSelector"), obj.GetName(), err.Error())
		return nil
	}
	key := selector.String()
	found, cached := r.cache[key]
	if !cached {
		load := r.pods
		if r.baseline != nil && selector.Empty() {
			load = r.baseline
		}
		pods, err := load()
		if err != nil {
			c.Unavailable = fmt.Sprintf("Pod metadata: %v", err)
			return nil
		}
		found = slices.ContainsFunc(pods, func(set labels.Set) bool { return selector.Matches(set) })
		r.cache[key] = found
	}
	if !found {
		c.add(warning("SelectorNoPods"), obj.GetName(), "selector={"+key+"} · Pods=0")
	}
	return nil
}

var policyConditions = []struct {
	typ     string
	failure diagnostic
}{
	{"Accepted", problem("AcceptedFalse")},
	{"ResolvedRefs", problem("ResolvedRefsFalse")},
	{"Programmed", problem("ProgrammedFalse")},
}

func (c *analysisCheck) checkConditions(obj *unstructured.Unstructured) error {
	var policy struct {
		Status struct {
			Conditions []metav1.Condition `json:"conditions"`
		} `json:"status"`
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &policy); err != nil {
		return fmt.Errorf("%s: %w", obj.GetName(), err)
	}
	generation := obj.GetGeneration()
	pending := ""
	// Programmed can repeat Accepted. Report the first current, actionable failure once per object.
	for _, rule := range policyConditions {
		typ := rule.typ
		cond := apimeta.FindStatusCondition(policy.Status.Conditions, typ)
		switch {
		case cond == nil:
			if pending == "" {
				pending = fmt.Sprintf("%s — generation=%d", typ, generation)
			}
		case cond.ObservedGeneration != generation || cond.Status == metav1.ConditionUnknown:
			if pending == "" {
				pending = fmt.Sprintf("%s=%s · observedGeneration=%d · generation=%d",
					typ, cond.Status, cond.ObservedGeneration, generation)
			}
		case cond.Status == metav1.ConditionFalse:
			c.add(rule.failure,
				obj.GetName(),
				fmt.Sprintf("%s=False · %s · %s", typ, cond.Reason, cond.Message),
			)
			return nil
		}
	}
	if pending != "" {
		c.add(warning("StatusPending"), obj.GetName(), pending)
	}
	return nil
}
