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
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	"google.golang.org/protobuf/proto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	extensions "github.com/openkruise/agentio/api/extensions/v1"
	security "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/pkg/diagnosis"
	"github.com/openkruise/agentio/pkg/model"
)

type publishedPolicy struct {
	diagnosis.Reference
	Body json.RawMessage `json:"body,omitempty"`
}

func (s *Server) diagnose(r *http.Request) (any, error) {
	ns, err := namespace(r)
	if err != nil {
		return nil, err
	}
	name := r.URL.Query().Get("name")
	if err := validName(name); err != nil {
		return nil, err
	}
	target := r.URL.Query().Get("target")
	if target != "" && target != "workload" {
		return nil, apierrors.NewBadRequest("unknown diagnosis target")
	}
	if r.Method == http.MethodPost {
		return s.simulateRequest(r, ns, name, target)
	}
	snapshot, err := s.publication(r, ns, name, target)
	if err != nil {
		return nil, err
	}
	view, err := prepareInspection(snapshot)
	if err != nil {
		return nil, err
	}
	view.report.InspectionID = rand.Text()
	s.inspections.Set(view.report.InspectionID, view)
	return view.report, nil
}

func (s *Server) publication(r *http.Request, ns, name, target string) (diagnosis.Snapshot, error) {
	var snapshot diagnosis.Snapshot
	params := url.Values{"namespace": {ns}, "name": {name}}
	if target != "" {
		params.Set("target", target)
	}
	path := diagnosis.SnapshotPath + "?" + params.Encode()
	if err := s.getDiagnostic(r.Context(), path, &snapshot); err != nil {
		return snapshot, err
	}
	if snapshot.Target != target || snapshot.Namespace != ns || snapshot.Name != name || snapshot.Replica == "" ||
		snapshot.State == "" {
		return snapshot, fmt.Errorf("agentiod returned an unexpected Sandbox publication")
	}
	return snapshot, nil
}

func (s *Server) simulateRequest(r *http.Request, ns, name, target string) (any, error) {
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	var flow simulationRequest
	if err := decode(r, &flow); err != nil {
		return nil, err
	}
	if flow.InspectionID == "" {
		return nil, apierrors.NewBadRequest("inspectionID is required; open an inspection first")
	}
	view, ok := s.inspections.Get(flow.InspectionID)
	if !ok || view.report.Namespace != ns || view.report.Name != name || view.report.Target != target {
		return nil, apierrors.NewGone("Snapshot unavailable. Refresh the inspection before simulating again.")
	}
	if flow.SandboxUID != "" &&
		!slices.ContainsFunc(
			view.report.Sandboxes,
			func(b diagnosis.Binding) bool { return b.UID == flow.SandboxUID },
		) {
		return nil, apierrors.NewBadRequest("Sandbox is not bound to this workload in this inspection")
	}
	request, err := flow.httpRequest(r.Context())
	if err != nil {
		return nil, apierrors.NewBadRequest(err.Error())
	}
	return map[string]any{
		"inspectionID":    view.report.InspectionID,
		"replica":         view.report.Replica,
		"snapshotVersion": view.report.SnapshotVersion,
		"sandboxUID":      flow.SandboxUID,
		"trace":           view.simulate(request, flow.SandboxUID),
	}, nil
}

func prepareInspection(snapshot diagnosis.Snapshot) (*inspection, error) {
	view := &inspection{
		profiles: make([]*simulationProfile, len(snapshot.Policies)),
		report:   sandboxReport{Sandbox: snapshot.Sandbox, Policies: make([]publishedPolicy, len(snapshot.Policies))},
	}
	for i, resource := range snapshot.Policies {
		policy := &view.report.Policies[i]
		policy.Reference = resource.Reference
		isProfile := policy.Kind == "Sandbox" || strings.HasSuffix(policy.Kind, "SecurityProfile")
		if !policy.Available {
			if isProfile {
				view.profiles[i] = &simulationProfile{issue: "missingReference"}
			}
			continue
		}
		var err error
		switch {
		case isProfile:
			profile := new(security.SecurityProfile)
			if err = proto.Unmarshal(resource.Value, profile); err != nil {
				return nil, err
			}
			if policy.Kind == "Sandbox" {
				policy.UID = profile.Uid
			} else if profile.Uid != policy.UID {
				policy.Available = false
				view.profiles[i] = &simulationProfile{issue: "missingReference"}
				continue
			}
			policy.Body, err = view.prepareProfile(i, profile)
		case policy.Kind == "TrafficPolicy" || policy.Kind == "GlobalTrafficPolicy" || policy.Kind == "AgentioConfig":
			var message proto.Message = new(security.TrafficPolicy)
			if policy.Kind == "AgentioConfig" {
				message = new(extensions.EgressPolicies)
			}
			if err = proto.Unmarshal(resource.Value, message); err != nil {
				return nil, err
			}
			policy.Body, err = diagnosis.MarshalRedactedProto(message)
		default:
			return nil, fmt.Errorf("unknown published resource kind %q", policy.Kind)
		}
		if err != nil {
			return nil, err
		}
	}
	return view, nil
}

func (view *inspection) prepareProfile(index int, src *security.SecurityProfile) (json.RawMessage, error) {
	var policy *model.HTTPPolicy
	if err := json.Unmarshal(src.PolicyJson, &policy); err != nil {
		return nil, err
	}
	var spec agents.SecurityProfileSpec
	if policy != nil {
		spec = agents.SecurityProfileSpec{Rules: policy.Rules, Inputs: policy.Inputs, Audit: policy.Audit}
	}
	if view.report.State == "published" {
		if policy == nil {
			view.profiles[index] = &simulationProfile{issue: "invalidPublishedProfile"}
		} else {
			view.profiles[index] = compileSimulation(src, spec)
		}
	}
	diagnosis.RedactSecurityProfile(&spec)
	sni, err := diagnosis.MarshalRedactedProto(src.GetSniPolicy())
	if err != nil {
		return nil, err
	}
	tcp, err := diagnosis.MarshalRedactedProto(src.GetTcpPolicy())
	if err != nil {
		return nil, err
	}
	return diagnosis.MarshalRedactedJSON(
		map[string]any{
			"rules":     spec.Rules,
			"inputs":    spec.Inputs,
			"audit":     spec.Audit,
			"sniPolicy": sni,
			"tcpPolicy": tcp,
		},
	)
}
