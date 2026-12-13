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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openkruise/agentio/pkg/model"
)

func TestDraftAttachmentScope(t *testing.T) {
	s := Server{rootNamespace: "custom-system"}
	for _, tc := range []struct {
		kind      string
		namespace string
		selector  map[string]any
		local     bool
		remote    bool
	}{
		{"TrafficPolicy", "custom-system", map[string]any{}, true, true},
		{"TrafficPolicy", "custom-system", map[string]any{"matchLabels": map[string]any{"role": "worker"}}, true, false},
		{"TrafficPolicy", "demo", map[string]any{}, true, false},
		{"SecurityProfile", "custom-system", map[string]any{}, true, false},
		{"GlobalSecurityProfile", "", map[string]any{"matchExpressions": []any{map[string]any{"key": "role", "operator": "Exists"}}}, true, false},
		{"GlobalTrafficPolicy", "", map[string]any{}, true, true},
	} {
		t.Run(tc.kind+"/"+tc.namespace, func(t *testing.T) {
			var kind resourceType
			for _, item := range resourceTypes {
				if item.Kind == tc.kind {
					kind = item
					break
				}
			}
			target, issues := s.draftAttachment(
				kind,
				metav1.ObjectMeta{Name: "test", Namespace: tc.namespace},
				map[string]any{"selector": tc.selector},
				true,
			)
			if len(issues) > 0 {
				t.Fatal(issues)
			}
			if target.Selects(
				model.Workload{Namespace: tc.namespace, Labels: map[string]string{"role": "worker"}},
			) != tc.local ||
				target.Selects(model.Workload{Namespace: "other"}) != tc.remote {
				t.Fatalf("unexpected attachment %+v", target.Target)
			}
		})
	}
}

func TestDraftInvalidFieldsHaveSourceLocations(t *testing.T) {
	report := draftReport{lines: map[string]int{}}
	obj := parseDraft(
		"apiVersion: agents.kruise.io/v1alpha1\nkind: SecurityProfile\nmetadata: {name: a, namespace: demo}\nspec:\n  rules:\n    - name: some-rule\n      actions: {bypass: true}\n  selector: {}\n  typo: bad\n",
		&report,
	)
	if len(report.Issues) > 0 {
		t.Fatal(report.Issues)
	}
	kind := validateDraftIdentity(obj, &report)
	_, errs := new(Server).draftAttachment(kind, obj.Metadata, obj.Spec, true)
	for _, e := range errs {
		report.addIssue(e.Field, e.ErrorBody())
	}
	if len(report.Issues) != 1 || report.Issues[0].Path != "spec.typo" || report.Issues[0].Line != 9 {
		t.Fatal(report.Issues)
	}
	report.addIssue("spec.rules[0].actions.missing", "required")
	if last := report.Issues[1]; last.Line != 7 {
		t.Fatal(last)
	}
}
