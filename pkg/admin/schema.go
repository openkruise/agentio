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

// Package admin serves the read-only policy workbench.
package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/openapi"
)

type resourceType struct {
	Resource     string `json:"resource"`
	Kind         string `json:"kind"`
	Namespaced   bool   `json:"namespaced"`
	groupVersion schema.GroupVersion
}

var resourceTypes = []resourceType{
	{"trafficpolicies", "TrafficPolicy", true, agents.GroupVersion},
	{"securityprofiles", "SecurityProfile", true, agents.GroupVersion},
	{"globaltrafficpolicies", "GlobalTrafficPolicy", false, agents.GroupVersion},
	{"globalsecurityprofiles", "GlobalSecurityProfile", false, agents.GroupVersion},
}

func (t resourceType) gvr() schema.GroupVersionResource {
	return t.groupVersion.WithResource(t.Resource)
}

type schemaCatalog struct {
	client      openapi.ClientWithContext
	mu          sync.Mutex
	version     string
	definitions map[string]any
	byKind      map[string]json.RawMessage
}

func (c *schemaCatalog) get(ctx context.Context, t resourceType) (json.RawMessage, error) {
	kind, gv := t.Kind, t.groupVersion
	paths, err := c.client.PathsWithContext(ctx)
	if err != nil {
		return nil, err
	}
	path := "apis/" + gv.String()
	if gv.Group == "" {
		path = "api/" + gv.Version
	}
	group, ok := paths[path]
	if !ok {
		return nil, fmt.Errorf("OpenAPI v3 unavailable for %s", gv)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.definitions == nil || c.version != group.ServerRelativeURL() {
		data, err := group.SchemaWithContext(ctx, "application/json")
		if err != nil {
			return nil, err
		}
		var doc struct {
			Components struct{ Schemas map[string]any }
		}
		if err = json.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
		c.version, c.definitions, c.byKind = group.ServerRelativeURL(), doc.Components.Schemas, make(
			map[string]json.RawMessage,
		)
	}
	if cached := c.byKind[kind]; cached != nil {
		return cached, nil
	}
	for _, item := range c.definitions {
		obj, _ := item.(map[string]any)
		gvks, _ := obj["x-kubernetes-group-version-kind"].([]any)
		for _, entry := range gvks {
			id, _ := entry.(map[string]any)
			if id["kind"] != kind || id["version"] != gv.Version || id["group"] != gv.Group {
				continue
			}
			fields, _ := obj["properties"].(map[string]any)
			if fields["spec"] == nil {
				continue
			}
			root, err := expandSchema(fields["spec"], c.definitions, map[string]bool{})
			if err != nil {
				return nil, err
			}
			result, err := json.Marshal(root)
			if err == nil {
				c.byKind[kind] = result
			}
			return result, err
		}
	}
	return nil, fmt.Errorf("spec schema not found for %s in %s", kind, gv)
}

// The discovery document can share components. Return a self-contained schema for the selected spec.
func expandSchema(value any, defs map[string]any, visiting map[string]bool) (any, error) {
	switch n := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(n))
		if ref, ok := n["$ref"].(string); ok {
			name, ok := strings.CutPrefix(ref, "#/components/schemas/")
			if !ok || defs[name] == nil || visiting[name] {
				return nil, fmt.Errorf("unresolved schema reference %s", ref)
			}
			visiting[name] = true
			resolved, err := expandSchema(defs[name], defs, visiting)
			delete(visiting, name)
			if err != nil {
				return nil, err
			}
			out, ok = resolved.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid schema reference %s", ref)
			}
		}
		for key, child := range n {
			if key == "$ref" {
				continue
			}
			v, err := expandSchema(child, defs, visiting)
			if err != nil {
				return nil, err
			}
			out[key] = v
		}
		return out, nil
	case []any:
		out := make([]any, len(n))
		for i, child := range n {
			v, err := expandSchema(child, defs, visiting)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	default:
		return value, nil
	}
}
