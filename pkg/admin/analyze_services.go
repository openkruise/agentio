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
	"strings"

	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
	"github.com/openkruise/agentio/pkg/model"
)

// Only check Kubernetes references. A DNS-only processor can point to an
// external service. A gateway declaration alone need not receive traffic.
func serviceReferences(snapshot *analysisConfig) []string {
	var refs []string
	processor := func(p *configv1.ExtProcProvider) {
		if ref := p.GetServiceRef(); ref != nil && model.ValidateExtProcServiceRef(p) == nil {
			refs = append(refs, ref.GetNamespace()+"/"+ref.GetName())
		}
	}
	for _, item := range snapshot.items {
		cfg := item.config
		for _, rule := range cfg.EgressPolicies {
			if rule.GetPolicy() == extensionsv1.EgressPolicyAction_GATEWAY {
				if key, ok := model.GatewayKeyFromService(rule.GetGateway().GetService()); ok {
					refs = append(refs, key)
				}
			}
		}
		processor(cfg.SandboxExtProc)
		for _, g := range cfg.EgressGateways {
			processor(g.ExtProc)
		}
		for _, p := range cfg.AdditionalExtProcs {
			processor(p)
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

func (s *Server) checkServices(ctx context.Context, c *analysisCheck, snapshot *analysisConfig) error {
	if !snapshot.synced || len(snapshot.items) == 0 {
		c.Skipped = "configPending"
		return nil
	}
	refs := serviceReferences(snapshot)
	if len(refs) == 0 {
		c.Skipped = "noServiceRefs"
		return nil
	}
	var first error
	for _, key := range refs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.checkService(ctx, c, key); err != nil {
			if first == nil {
				first = fmt.Errorf("%s: %w", key, err)
			}
			continue
		}
		c.Count++
	}
	return first
}

func (s *Server) checkService(ctx context.Context, c *analysisCheck, key string) error {
	ns, name, _ := strings.Cut(key, "/")
	services := s.client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "services"}).Namespace(ns)
	svc, err := services.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		c.add(problem("ServiceMissing"), key, "Service · NotFound")
		return nil
	}
	if err != nil {
		return err
	}
	kind, _, err := unstructured.NestedString(svc.Object, "spec", "type")
	if err != nil {
		return err
	}
	if kind == "ExternalName" {
		if len(c.Notes) == 0 {
			c.Notes = append(c.Notes, "externalName")
		}
		return nil
	}
	endpoints := s.client.Resource(discoveryv1.SchemeGroupVersion.WithResource("endpointslices")).Namespace(ns)
	opts := metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + name, Limit: 100}
	for {
		page, err := endpoints.List(ctx, opts)
		if err != nil {
			return err
		}
		for i := range page.Items {
			var slice discoveryv1.EndpointSlice
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(page.Items[i].Object, &slice); err != nil {
				return err
			}
			for _, ep := range slice.Endpoints {
				cond := ep.Conditions
				if len(ep.Addresses) > 0 && (cond.Ready == nil || *cond.Ready) &&
					(cond.Terminating == nil || !*cond.Terminating) {
					return nil
				}
			}
		}
		opts.Continue = page.GetContinue()
		if opts.Continue == "" {
			break
		}
	}
	c.add(problem("NoReadyEndpoint"), key, "EndpointSlice · ready=0")
	return nil
}
