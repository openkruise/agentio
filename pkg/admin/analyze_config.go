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
	"encoding/json"
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/diagnosis"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
)

type analysisConfig struct {
	synced   bool
	failures []diagnosis.Failure
	items    []configItem
}

type configItem struct {
	name   string
	config *configv1.AgentioConfig
}

func (s *Server) loadAnalysisConfig(ctx context.Context) (*analysisConfig, error) {
	// configz filters items by kind, but compiler failures have control-plane scope.
	var snapshot struct {
		Synced   bool                `json:"synced"`
		Failures []diagnosis.Failure `json:"failures"`
		Items    []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec json.RawMessage `json:"spec"`
		} `json:"items"`
	}
	if err := s.getDiagnostic(ctx, "/debug/configz?kind=AgentioConfig", &snapshot); err != nil {
		return nil, err
	}

	result := &analysisConfig{synced: snapshot.Synced, failures: snapshot.Failures}
	decoder := protojson.UnmarshalOptions{DiscardUnknown: true}
	for _, item := range snapshot.Items {
		var cfg configv1.AgentioConfig
		if err := decoder.Unmarshal(item.Spec, &cfg); err != nil {
			return nil, fmt.Errorf("%s: %w", item.Metadata.Name, err)
		}
		result.items = append(result.items, configItem{item.Metadata.Name, &cfg})
	}
	return result, nil
}

func (c *analysisCheck) checkConfig(snapshot *analysisConfig, namespace string) error {
	c.Count = len(snapshot.items)
	if !snapshot.synced {
		c.add(warning("SyncPending"), agentiod, "synced=false")
	} else if c.Count == 0 {
		c.add(warning("ConfigMissing"), agentiod, "AgentioConfig · 0")
	}
	for _, failure := range snapshot.failures {
		c.add(problem("CompileFailed"), failure.Key, failure.Message)
	}

	for _, item := range snapshot.items {
		c.checkRoutes(item.name, namespace, item.config)
	}
	return nil
}

// Reuse control-plane validation without doing DNS lookups or relying on redacted provider names.
func (c *analysisCheck) checkRoutes(name, namespace string, cfg *configv1.AgentioConfig) {
	compiled, err := policy.CompileEgressPolicies(nil, cfg, nil)
	if err == nil {
		_, err = policy.CompiledEgressPolicies(namespace, compiled)
	}
	if err != nil {
		c.add(problem("InvalidEgress"), name, err.Error())
	}
	for i, rule := range cfg.EgressPolicies {
		if i+1 < len(cfg.EgressPolicies) && len(rule.Namespaces)+len(rule.MatchHosts)+
			len(rule.MatchCidrs)+len(rule.MatchPorts) == 0 {
			c.add(warning("ShadowedEgress"), name, fmt.Sprintf("egressPolicies[%d] → egressPolicies[%d:]", i, i+1))
			break
		}
	}
	for _, gw := range model.GatewaysFromAgentioConfig(cfg) {
		if gw.Source == model.GatewaySourceConflict {
			c.add(problem("DuplicateGateway"), name, "egressGateways · "+gw.Namespace+"/"+gw.Name)
		}
		if err := model.ValidateExtProcServiceRef(gw.Config.GetExtProc()); err != nil {
			c.add(problem("InvalidExtProc"), name, gw.Namespace+"/"+gw.Name+" · "+err.Error())
		}
	}
	if err := model.ValidateExtProcServiceRef(cfg.SandboxExtProc); err != nil {
		c.add(problem("InvalidExtProc"), name, "sandboxExtProc · "+err.Error())
	}
	if err := model.ValidateAdditionalExtProcs(cfg.AdditionalExtProcs); err != nil {
		c.add(problem("InvalidExtProc"), name, err.Error())
	}
}
