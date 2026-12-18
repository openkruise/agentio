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
	"encoding/json"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Only report provable first-match conflicts. Equal priorities across resources
// or overlapping patterns alone do not imply that a rule is unreachable.
func checkRuleOrder(c *analysisCheck, obj *unstructured.Unstructured) error {
	paths := [][]string{{"ingress", "rules"}, {"egress", "rules"}}
	if strings.HasSuffix(c.Kind, "SecurityProfile") {
		paths = [][]string{{"rules"}}
	}
	for _, path := range paths {
		raw, ok, err := unstructured.NestedFieldNoCopy(obj.Object, append([]string{"spec"}, path...)...)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		rules, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("%s: expected rule list", obj.GetName())
		}
		if len(rules) < 2 {
			continue
		}
		if err := inspectOrder(c, obj.GetName(), strings.Join(path, "."), rules); err != nil {
			return err
		}
	}
	return nil
}

type orderedRule struct {
	index  int
	action string
}

// Compare exact matches using sorted JSON object keys. Keep keys only for this
// rule list and never return match values (e.g. request headers) to the UI.
func inspectOrder(c *analysisCheck, name, path string, rules []any) error {
	previous := make(map[string]orderedRule)
	var catchAll *orderedRule
	for i, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: invalid %s[%d]", name, path, i)
		}
		match, action, all := ruleMatch(path, rule)
		encoded, err := json.Marshal(match)
		if err != nil {
			return err
		}
		prior, covered := previous[string(encoded)]
		if catchAll != nil {
			prior, covered = *catchAll, true
		}
		if covered {
			issue := warning("RuleShadowed")
			if action != "" && action != prior.action {
				issue = warning("RuleConflict")
			}
			evidence := fmt.Sprintf("%s[%d] %s → %s[%d] %s", path, prior.index, prior.action, path, i, action)
			c.add(issue, name, evidence)
			return nil
		}
		if action != "" {
			current := orderedRule{i, action}
			if all {
				catchAll = &current
			} else {
				previous[string(encoded)] = current
			}
		}
	}
	return nil
}

func ruleMatch(path string, rule map[string]any) (match any, action string, all bool) {
	if path == "rules" {
		actions, _ := rule["actions"].(map[string]any)
		switch {
		case actions["bypass"] == true:
			action = "bypass"
		case actions["block"] != nil:
			action = "block"
		}
		return rule["match"], action, false
	}
	action, _ = rule["action"].(string)
	from, _ := rule["from"].([]any)
	to, _ := rule["to"].([]any)
	ports, _ := rule["ports"].([]any)
	return [3][]any{from, to, ports}, action, len(from)+len(to)+len(ports) == 0
}
