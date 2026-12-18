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

package debug

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	extensions "github.com/openkruise/agentio/api/extensions/v1"
	sandboxv1 "github.com/openkruise/agentio/api/sandbox/v1"
	security "github.com/openkruise/agentio/api/security/v1"
	workload "github.com/openkruise/agentio/api/workload/v1"
	"github.com/openkruise/agentio/pkg/compiler"
	"github.com/openkruise/agentio/pkg/diagnosis"
	"github.com/openkruise/agentio/pkg/model"
	podsource "github.com/openkruise/agentio/pkg/registry/kubernetes/pod"
)

// SandboxPath serves a scoped publication or a batch of publication summaries.
const SandboxPath = diagnosis.SnapshotPath

func serveSandbox(w http.ResponseWriter, r *http.Request, sources Sources, c *compiler.Compiler) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	query := r.URL.Query()
	ns, name := query.Get("namespace"), query.Get("name")
	if ns == "" || name == "" || strings.ContainsAny(ns+name, "/") {
		http.Error(w, "namespace and name are required", http.StatusBadRequest)
		return
	}
	var snapshot diagnosis.Snapshot
	var err error
	target := query.Get("target")
	if query.Get("view") == "summary" {
		servePublicationSummaries(w, sources, ns, target, query["name"])
		return
	}
	switch target {
	case "":
		snapshot, err = inspectSandbox(sources.Snapshot(), sources.SandboxSource, ns, name)
	case "workload":
		snapshot, err = inspectPod(
			sources.Snapshot(),
			sources.SandboxSource,
			ns,
			name,
			podsource.WorkloadUIDForName(sources.ClusterID, ns, name),
		)
	default:
		http.Error(w, "unknown diagnosis target", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	snapshot.Replica, err = os.Hostname()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if snapshot.Target == "" && snapshot.UID == "" && sources.SandboxUIDForName != nil {
		snapshot.UID = sources.SandboxUIDForName(ns, name)
	}
	snapshot.Failures = configDebugFailures(c.FailuresFor(sandboxFailureKeys(snapshot)))
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(snapshot); err != nil {
		log.Warn("write sandbox snapshot", "error", err)
	}
}

func servePublicationSummaries(w http.ResponseWriter, sources Sources, ns, target string, names []string) {
	if len(names) > diagnosis.SummaryBatch || (target != "" && target != "workload") {
		http.Error(w, "invalid summary request", http.StatusBadRequest)
		return
	}
	items := make(map[string]diagnosis.Publication, len(names))
	published := sources.Snapshot()
	for _, key := range names {
		if key == "" || strings.Contains(key, "/") {
			http.Error(w, "invalid resource name", http.StatusBadRequest)
			return
		}
		item, err := publicationSummary(published, sources, ns, key, target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		items[key] = item
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(items); err != nil {
		log.Warn("write publication summaries", "error", err)
	}
}

func publicationSummary(
	snapshot model.ResourceSet, sources Sources, namespace, name, target string,
) (diagnosis.Publication, error) {
	if target == "workload" {
		uid := podsource.WorkloadUIDForName(sources.ClusterID, namespace, name)
		result := diagnosis.Publication{State: "unpublished"}
		if item, ok := snapshot.Get(model.ResourceKey{TypeURL: model.AddressType, Name: uid}); ok &&
			item.IsWorkloadAddress() {
			result.State = "published"
		}
		for _, item := range snapshot.ListSandboxesByAttester(uid) {
			if item.MatchesSource(sources.SandboxSource) {
				result.Sandboxes++
			}
		}
		return result, nil
	}
	report, err := inspectSandbox(snapshot, sources.SandboxSource, namespace, name)
	if err != nil {
		return diagnosis.Publication{}, err
	}
	result := diagnosis.Publication{
		State:             report.State,
		WorkloadName:      report.WorkloadName,
		WorkloadNamespace: report.WorkloadNamespace,
	}
	result.InlineRules, err = report.InlineRuleCount()
	return result, err
}

func inspectSandbox(
	snapshot model.ResourceSet,
	source model.SourceReader,
	namespace, name string,
) (diagnosis.Snapshot, error) {
	report := diagnosis.Snapshot{
		Sandbox: diagnosis.Sandbox{
			SnapshotVersion: snapshot.Version(),
			Namespace:       namespace,
			Name:            name,
			State:           "unpublished",
		},
		Policies: []diagnosis.Resource{},
	}
	items := snapshot.Lookup(model.SandboxType, namespace+"/"+name)
	if len(items) == 0 {
		return report, nil
	}
	items = slices.DeleteFunc(items, func(r model.Resource) bool { return !r.MatchesSource(source) })
	if len(items) == 0 {
		report.State = "sourceChanged"
		return report, nil
	}
	if len(items) > 1 {
		report.State = "ambiguous"
		return report, nil
	}
	var sb sandboxv1.Sandbox
	if err := items[0].Value.UnmarshalTo(&sb); err != nil {
		return report, err
	}
	report.UID, report.WorkloadUID = sb.Uid, sb.GetAttester().GetWorkloadUid()
	report.State = "unbound"
	if report.WorkloadUID != "" {
		report.State = "workloadUnavailable"
		if err := readWorkload(snapshot, &report); err != nil {
			return report, err
		}
	}
	appendInline(&report, &sb, diagnosis.Binding{Namespace: namespace, Name: name})
	return report, nil
}

func inspectPod(
	snapshot model.ResourceSet,
	source model.SourceReader,
	namespace, name, uid string,
) (diagnosis.Snapshot, error) {
	report := diagnosis.Snapshot{
		Sandbox: diagnosis.Sandbox{
			Target:          "workload",
			Namespace:       namespace,
			Name:            name,
			WorkloadUID:     uid,
			SnapshotVersion: snapshot.Version(),
			State:           "unpublished",
		},
		Policies: []diagnosis.Resource{},
	}
	if err := readWorkload(snapshot, &report); err != nil {
		return report, err
	}
	for _, item := range snapshot.ListSandboxesByAttester(uid) {
		if !item.MatchesSource(source) {
			continue
		}
		var sb sandboxv1.Sandbox
		if err := item.Value.UnmarshalTo(&sb); err != nil {
			return report, err
		}
		binding := diagnosis.Binding{UID: sb.Uid, Name: sb.Uid}
		if len(item.Aliases) > 0 {
			binding.Namespace, binding.Name, _ = strings.Cut(item.Aliases[0], "/")
		}
		report.Sandboxes = append(report.Sandboxes, binding)
		appendInline(&report, &sb, binding)
	}
	return report, nil
}

func readWorkload(snapshot model.ResourceSet, report *diagnosis.Snapshot) error {
	item, ok := snapshot.Get(model.ResourceKey{TypeURL: model.AddressType, Name: report.WorkloadUID})
	if !ok {
		return nil
	}
	encoded, err := item.Generate(model.ClientScope{Class: model.ClientEPE}, model.AddressType)
	if err != nil {
		return err
	}
	var address workload.Address
	if err := encoded.Value.UnmarshalTo(&address); err != nil {
		return err
	}
	if address.GetWorkload() != nil {
		report.State = "published"
		report.WorkloadName = address.GetWorkload().Name
		report.WorkloadNamespace = address.GetWorkload().Namespace
		for _, extension := range address.GetWorkload().Extensions {
			switch conf := extension.GetConfig(); {
			case conf.MessageIs(&extensions.PolicyReference{}):
				var refs extensions.PolicyReference
				if err := conf.UnmarshalTo(&refs); err != nil {
					return err
				}
				for _, ref := range refs.Resources {
					p, err := readPolicyRef(snapshot, refs.TypeUrl, ref)
					if err != nil {
						return err
					}
					report.Policies = append(report.Policies, p)
				}
			case conf.MessageIs(&extensions.EgressPolicies{}):
				report.Policies = append(report.Policies, diagnosis.Resource{
					Reference: diagnosis.Reference{
						Kind:      "AgentioConfig",
						Name:      "egressPolicies",
						Available: true,
					},
					Value: conf.Value,
				})
			}
		}
	}
	return nil
}

func appendInline(report *diagnosis.Snapshot, sb *sandboxv1.Sandbox, binding diagnosis.Binding) {
	for _, ext := range sb.Extensions {
		if ext.MessageIs(&security.SecurityProfile{}) {
			report.Policies = append(report.Policies, diagnosis.Resource{
				Reference: diagnosis.Reference{
					Kind:       "Sandbox",
					Namespace:  binding.Namespace,
					Name:       binding.Name,
					SandboxUID: binding.UID,
					Available:  true,
				},
				Value: ext.Value,
			})
		}
	}
}

func readPolicyRef(
	snapshot model.ResourceSet,
	typeURL string,
	ref *extensions.PolicyResourceReference,
) (diagnosis.Resource, error) {
	p := diagnosis.Resource{Reference: diagnosis.Reference{Name: ref.Name, UID: ref.Uid}}
	switch typeURL {
	case model.TrafficPolicyType:
		p.Kind = "TrafficPolicy"
	case model.SecurityProfileType:
		p.Kind = "SecurityProfile"
	default:
		return p, fmt.Errorf("unsupported policy reference type %q", typeURL)
	}
	scope, key, _ := strings.Cut(ref.Name, "/")
	switch scope {
	case "global", "trafficPolicies":
		p.Kind = "Global" + p.Kind
		p.Name = key
	case "namespaced":
		p.Namespace, p.Name, _ = strings.Cut(key, "/")
	case "namespaces":
		p.Namespace, key, _ = strings.Cut(key, "/")
		p.Name = strings.TrimPrefix(key, "trafficPolicies/")
	}
	item, ok := snapshot.Get(model.ResourceKey{TypeURL: typeURL, Name: ref.Name})
	if !ok || ref.Uid == "" {
		return p, nil
	}
	p.Value = item.Value.Value
	p.Available = true
	return p, nil
}

func sandboxFailureKeys(snapshot diagnosis.Snapshot) []string {
	keys := []string{"AgentioConfig/configuration"}
	sandboxKeys := func(uid string) {
		for _, kind := range []string{"Sandbox", "SandboxPolicies", "SandboxResource"} {
			keys = append(keys, kind+"/"+uid)
		}
	}
	if snapshot.UID != "" {
		sandboxKeys(snapshot.UID)
	}
	for _, sb := range snapshot.Sandboxes {
		sandboxKeys(sb.UID)
	}
	keys = append(
		keys,
		"WDSWorkload/"+snapshot.WorkloadUID,
		"Workload/"+snapshot.WorkloadUID,
		"WorkloadPolicies/"+snapshot.WorkloadUID,
	)
	for _, p := range snapshot.Policies {
		kind := strings.TrimPrefix(p.Kind, "Global")
		if kind != "TrafficPolicy" && kind != "SecurityProfile" {
			continue
		}
		key := "global/" + p.Name
		if p.Namespace != "" {
			key = "namespaced/" + p.Namespace + "/" + p.Name
		}
		published := key
		if kind == "TrafficPolicy" {
			published = "trafficPolicies/" + p.Name
			if p.Namespace != "" {
				published = "namespaces/" + p.Namespace + "/" + published
			}
		}
		keys = append(keys, kind+"/"+key, kind+"Resource/"+published)
	}
	return keys
}
