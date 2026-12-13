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
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/openkruise/agentio/pkg/diagnosis"
)

const resourcePageSize = 20

type resourceRow struct {
	Name  string `json:"name"`
	Phase string `json:"phase"`
	Ready bool   `json:"ready"`
	IP    string `json:"ip,omitempty"`
	diagnosis.Publication
}

// Cache only summary columns. Labels and policy references are read on demand.
type resourceInventory struct {
	rows        []resourceRow
	at          time.Time
	unavailable string
}

func (s *Server) browseResources(r *http.Request) (any, error) {
	ns, err := namespace(r)
	if err != nil {
		return nil, err
	}
	kind := r.PathValue("resource")
	var gvr schema.GroupVersionResource
	var target string
	switch kind {
	case "workloads":
		gvr = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
		target = "workload"
	case "sandboxes":
		gvr = agents.GroupVersion.WithResource("sandboxes")
	default:
		return nil, apierrors.NewBadRequest("unsupported resource")
	}
	if name := r.PathValue("name"); name != "" {
		return s.resourceDetail(r, gvr, ns, name, target)
	}

	query := r.URL.Query()
	page := 1
	if query.Has("page") {
		page, err = strconv.Atoi(query.Get("page"))
		if err != nil || page < 1 {
			return nil, apierrors.NewBadRequest("invalid page")
		}
	}
	key := kind + "/" + ns
	inventory, ok := s.inventories.Get(key)
	if !ok || query.Get("refresh") == "true" {
		client := s.client.Resource(gvr).Namespace(ns)
		inventory, err = s.loadInventory(r.Context(), client, ns, target)
		if err != nil {
			return nil, err
		}
		s.inventories.Set(key, inventory)
	}
	return inventory.page(query, page), nil
}

func (s *Server) resourceDetail(
	r *http.Request,
	gvr schema.GroupVersionResource,
	ns, name, target string,
) (any, error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	// The shared workbench has list permission on Pods, including named field selectors.
	list, err := s.client.Resource(gvr).Namespace(ns).List(
		r.Context(),
		metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.name", name).String()},
	)
	if err != nil {
		return nil, err
	}
	if len(list.Items) == 0 {
		return nil, apierrors.NewNotFound(gvr.GroupResource(), name)
	}
	obj := &list.Items[0]
	row, err := summarizeResource(obj, target)
	if err != nil {
		return nil, err
	}
	nodePath := "status"
	if target == "workload" {
		nodePath = "spec"
	}
	node, _, err := unstructured.NestedString(obj.Object, nodePath, "nodeName")
	if err != nil {
		return nil, err
	}
	detail := map[string]any{
		"resource": row,
		"labels":   obj.GetLabels(),
		"node":     node,
		"created":  obj.GetCreationTimestamp(),
	}
	if target == "workload" {
		account, _, err := unstructured.NestedString(obj.Object, "spec", "serviceAccountName")
		if err != nil {
			return nil, err
		}
		detail["account"] = account
	}
	snapshot, err := s.publication(r, ns, name, target)
	if err != nil {
		detail["unavailable"] = err.Error()
		return detail, nil
	}
	detail["publication"] = snapshot.Sandbox
	if target == "" {
		count, err := snapshot.InlineRuleCount()
		if err != nil {
			return nil, err
		}
		detail["inlineRules"] = count
	}
	refs := make([]diagnosis.Reference, 0, len(snapshot.Policies))
	for _, p := range snapshot.Policies {
		if p.Kind != "Sandbox" {
			refs = append(refs, p.Reference)
		}
	}
	detail["policies"] = refs
	return detail, nil
}

func summarizeResource(obj *unstructured.Unstructured, target string) (resourceRow, error) {
	var status struct {
		Phase      string `json:"phase"`
		PodIP      string `json:"podIP"`
		SandboxIP  string `json:"sandboxIp"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	}
	raw, _, err := unstructured.NestedMap(obj.Object, "status")
	if err != nil {
		return resourceRow{}, err
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &status); err != nil {
		return resourceRow{}, err
	}
	row := resourceRow{Name: obj.GetName(), Phase: cmp.Or(status.Phase, "Unknown"), IP: status.SandboxIP}
	if target == "workload" {
		row.IP = status.PodIP
	}
	for _, condition := range status.Conditions {
		if condition.Type == "Ready" {
			row.Ready = condition.Status == "True"
		}
	}
	if obj.GetDeletionTimestamp() != nil {
		row.Phase, row.Ready = "Terminating", false
	}
	return row, nil
}

func (s *Server) loadInventory(
	ctx context.Context,
	client dynamic.ResourceInterface,
	ns, target string,
) (*resourceInventory, error) {
	inventory := &resourceInventory{at: time.Now().UTC()}
	err := visitResources(ctx, client, diagnosis.SummaryBatch, func(obj *unstructured.Unstructured) error {
		row, err := summarizeResource(obj, target)
		if err != nil {
			return err
		}
		inventory.rows = append(inventory.rows, row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(inventory.rows, func(a, b resourceRow) int { return strings.Compare(a.Name, b.Name) })
	for batch := range slices.Chunk(inventory.rows, diagnosis.SummaryBatch) {
		params := url.Values{"namespace": {ns}, "target": {target}, "view": {"summary"}}
		for _, row := range batch {
			params.Add("name", row.Name)
		}
		var published map[string]diagnosis.Publication
		if err := s.getDiagnostic(ctx, diagnosis.SnapshotPath+"?"+params.Encode(), &published); err != nil {
			inventory.unavailable = err.Error()
			break
		}
		for i := range batch {
			item := published[batch[i].Name]
			if item.State == "" {
				inventory.unavailable = fmt.Sprintf("missing publication summary for %s", batch[i].Name)
				break
			}
			batch[i].Publication = item
		}
		if inventory.unavailable != "" {
			break
		}
	}
	return inventory, nil
}

func (inventory *resourceInventory) page(query url.Values, page int) any {
	search := strings.ToLower(strings.TrimSpace(query.Get("q")))
	status, state := query.Get("status"), query.Get("state")
	counts := map[string]int{"total": len(inventory.rows)}
	matches := make([]int, 0, len(inventory.rows))
	for i, row := range inventory.rows {
		if row.Ready {
			counts["ready"]++
		}
		if row.Sandboxes > 0 {
			counts["linked"]++
		}
		if row.State != "" {
			counts[row.State]++
		}
		if state != "" && row.State != state {
			continue
		}
		if status == "ready" && !row.Ready || status == "notReady" && row.Ready {
			continue
		}
		if search == "" || strings.Contains(row.Name, search) || strings.Contains(row.IP, search) ||
			strings.Contains(row.WorkloadName, search) {
			matches = append(matches, i)
		}
	}
	total := len(matches)
	page = min(page, max(1, (total+resourcePageSize-1)/resourcePageSize))
	start := (page - 1) * resourcePageSize
	if query.Get("sort") == "desc" {
		slices.Reverse(matches)
	}
	rows := make([]resourceRow, 0, resourcePageSize)
	for _, i := range matches[start:min(total, start+resourcePageSize)] {
		rows = append(rows, inventory.rows[i])
	}
	return map[string]any{
		"at":          inventory.at,
		"counts":      counts,
		"unavailable": inventory.unavailable,
		"page":        page,
		"pageSize":    resourcePageSize,
		"total":       total,
		"rows":        rows,
	}
}
