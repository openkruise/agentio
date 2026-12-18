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
	"net/http"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/labels"
)

type analysisReport struct {
	At              time.Time       `json:"at"`
	TookMS          int64           `json:"tookMs"`
	SystemNamespace string          `json:"systemNamespace"`
	Checks          []analysisCheck `json:"checks"`
}

type analysisCheck struct {
	Kind        string                   `json:"kind"`
	Count       int                      `json:"count"`
	Errors      int                      `json:"errors"`
	Warnings    int                      `json:"warnings"`
	Unavailable string                   `json:"unavailable,omitempty"`
	Skipped     string                   `json:"skipped,omitempty"`
	Notes       []string                 `json:"notes,omitempty"`
	Components  map[string]*podReadiness `json:"components,omitempty"`
	Findings    []finding                `json:"findings,omitempty"`
}

type podReadiness struct {
	Total int `json:"total"`
	Ready int `json:"ready"`
}

type finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
}

// Count all findings but keep separate samples so pending objects cannot crowd out errors.
func (c *analysisCheck) add(issue diagnostic, name, evidence string) {
	count := &c.Errors
	if issue.severity == "warning" {
		count = &c.Warnings
	}
	*count++
	if *count > 20 {
		return
	}
	if text := []rune(evidence); len(text) > 512 {
		evidence = string(text[:512]) + "…"
	}
	c.Findings = append(c.Findings, finding{issue.code, issue.severity, name, evidence})
}

type diagnostic struct {
	code     string
	severity string
}

func problem(code string) diagnostic { return diagnostic{code, "error"} }
func warning(code string) diagnostic { return diagnostic{code, "warning"} }

// An analyzer owns its output. Functions bound here share inputs only for the
// lifetime of this scan. Result order follows registration, not completion.
type analyzer struct {
	kind string
	run  func(*analysisCheck) error
}

// A typed input is lazy and shared within one run. An unavailable input
// affects only its consumers, and is never replaced by an empty snapshot.
type analysisInput[T any] func() (T, error)

func sharedInput[T any](read func() (T, error)) analysisInput[T] {
	return sync.OnceValues(read)
}

func (read analysisInput[T]) bind(kind string, inspect func(*analysisCheck, T) error) analyzer {
	return analyzer{kind, func(c *analysisCheck) error {
		value, err := read()
		if err != nil {
			return err
		}
		return inspect(c, value)
	}}
}

func (s *Server) analyzers(ctx context.Context, ns string) []analyzer {
	config := sharedInput(func() (*analysisConfig, error) { return s.loadAnalysisConfig(ctx) })
	checks := []analyzer{
		{"Pod", func(c *analysisCheck) error { return s.checkComponents(ctx, c) }},
		config.bind("AgentioConfig", func(c *analysisCheck, snapshot *analysisConfig) error {
			return c.checkConfig(snapshot, s.rootNamespace)
		}),
		config.bind("Service", func(c *analysisCheck, snapshot *analysisConfig) error {
			return s.checkServices(ctx, c, snapshot)
		}),
		{"Runtime", func(c *analysisCheck) error { return s.checkRuntime(ctx, c) }},
	}
	// A global selector must be evaluated across namespaces. Neither list is
	// requested unless a policy in that scope actually needs it.
	pods := func(scope string) labelSource {
		return sharedInput(func() ([]labels.Set, error) { return s.podLabels(ctx, scope) })
	}
	local, global := pods(ns), pods("")
	for _, t := range resourceTypes {
		scope, workloads := "", global
		if t.Namespaced {
			scope, workloads = ns, local
		}
		checks = append(checks, analyzer{t.Kind, func(c *analysisCheck) error {
			return s.checkPolicies(ctx, c, t, scope, workloads, global)
		}})
	}
	return checks
}

func runAnalyzers(plan []analyzer) []analysisCheck {
	checks := make([]analysisCheck, len(plan))
	var group sync.WaitGroup
	for i, a := range plan {
		group.Go(func() {
			c := &checks[i]
			c.Kind = a.kind
			if err := a.run(c); err != nil {
				c.Unavailable = err.Error()
			}
		})
	}
	group.Wait()
	return checks
}

func (s *Server) analyze(r *http.Request) (any, error) {
	ns, err := namespace(r)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	checks := runAnalyzers(s.analyzers(ctx, ns))
	return analysisReport{
		At:              time.Now().UTC(),
		TookMS:          time.Since(start).Milliseconds(),
		SystemNamespace: s.rootNamespace,
		Checks:          checks,
	}, nil
}
