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

// Package diagnosis defines the scoped publication exchanged between agentiod and the admin backend.
package diagnosis

import (
	"encoding/json"

	"google.golang.org/protobuf/proto"

	security "github.com/openkruise/agentio/api/security/v1"
)

// SnapshotPath is the agentiod endpoint for a single Sandbox publication.
const SnapshotPath = "/debug/sandboxz/snapshot"

// SummaryBatch bounds the number of names looked up in a single publication.
const SummaryBatch = 500

// Publication summarizes one resource without transmitting policy bodies.
type Publication struct {
	State             string `json:"state"`
	Sandboxes         int    `json:"sandboxes,omitempty"`
	WorkloadName      string `json:"workloadName,omitempty"`
	WorkloadNamespace string `json:"workloadNamespace,omitempty"`
	InlineRules       int    `json:"inlineRules,omitempty"`
}

// Sandbox identifies the selected publication, its source, and the bound workload.
type Sandbox struct {
	Target            string    `json:"target,omitempty"`
	WorkloadName      string    `json:"workloadName,omitempty"`
	WorkloadNamespace string    `json:"workloadNamespace,omitempty"`
	Sandboxes         []Binding `json:"sandboxes,omitempty"`
	Replica           string    `json:"replica"`
	SnapshotVersion   string    `json:"snapshotVersion"`
	State             string    `json:"state"`
	Namespace         string    `json:"namespace"`
	Name              string    `json:"name"`
	UID               string    `json:"uid,omitempty"`
	WorkloadUID       string    `json:"workloadUID,omitempty"`
	Failures          []Failure `json:"failures,omitempty"`
}

// Binding identifies one Sandbox hosted by the selected workload in this publication.
type Binding struct {
	UID       string `json:"uid"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Failure records a compiler error associated with the Sandbox or a referenced policy.
type Failure struct {
	Key     string `json:"key"`
	Message string `json:"message"`
}

// Reference identifies a policy and indicates whether its published configuration is available.
type Reference struct {
	SandboxUID string `json:"sandboxUID,omitempty"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
	Available  bool   `json:"available"`
}

// Resource pairs a policy reference with its serialized xDS protobuf.
type Resource struct {
	Reference
	Value []byte `json:"value,omitempty"`
}

// Snapshot contains the Sandbox and its policies in published order.
type Snapshot struct {
	Sandbox
	Policies []Resource `json:"policies"`
}

// InlineRuleCount counts HTTP, TCP and SNI rules in the published inline profiles.
func (report Snapshot) InlineRuleCount() (int, error) {
	total := 0
	for _, policy := range report.Policies {
		if policy.Kind != "Sandbox" {
			continue
		}
		var profile security.SecurityProfile
		if err := proto.Unmarshal(policy.Value, &profile); err != nil {
			return 0, err
		}
		var httpRules struct {
			Rules []struct{} `json:"rules"`
		}
		if len(profile.PolicyJson) > 0 {
			if err := json.Unmarshal(profile.PolicyJson, &httpRules); err != nil {
				return 0, err
			}
		}
		total += len(httpRules.Rules) + len(profile.GetTcpPolicy().GetRules()) + len(profile.GetSniPolicy().GetRules())
	}
	return total, nil
}
