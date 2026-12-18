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
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	yamlv3 "go.yaml.in/yaml/v3"
	ext "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	extv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structural "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	schemacel "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/listtype"
	crdvalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kubevalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"

	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
	"github.com/openkruise/agentio/pkg/validation"
)

type draftObject struct {
	metav1.TypeMeta `json:",inline"`
	Metadata        metav1.ObjectMeta `json:"metadata"`
	Spec            map[string]any    `json:"spec"`
	Status          json.RawMessage   `json:"status,omitempty"`
}

type draftIssue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
	Line    int    `json:"line"`
}

type draftReport struct {
	lines    map[string]int
	Issues   []draftIssue   `json:"issues"`
	Coverage *draftCoverage `json:"coverage,omitempty"`
}
type draftCoverage struct {
	Existing     bool       `json:"existing"`
	Namespace    string     `json:"namespace,omitempty"`
	BeforeGlobal bool       `json:"beforeGlobal"`
	AfterGlobal  bool       `json:"afterGlobal"`
	Before       string     `json:"before"`
	After        string     `json:"after"`
	Pods         []draftPod `json:"pods"`
	Added        int        `json:"added"`
	Removed      int        `json:"removed"`
	Retained     int        `json:"retained"`
}
type draftPod struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels"`
	Change    string            `json:"change"`
}

var yamlLine = regexp.MustCompile(`line ([0-9]+)`)

func (s *Server) previewPolicy(r *http.Request) (any, error) {
	var req struct {
		YAML string `json:"yaml"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	report := draftReport{Issues: []draftIssue{}, lines: map[string]int{}}
	obj := parseDraft(req.YAML, &report)
	if len(report.Issues) > 0 {
		return report, nil
	}
	kind := validateDraftIdentity(obj, &report)
	if len(report.Issues) > 0 {
		return report, nil
	}
	ctx := r.Context()
	definition, err := s.schemas.get(ctx, kind)
	if err != nil {
		return nil, err
	}
	schemaErrs, err := checkDraftSchema(ctx, definition, obj.Spec)
	if err != nil {
		return nil, err
	}
	for _, e := range schemaErrs {
		report.addIssue(e.Field, e.ErrorBody())
	}
	if len(report.Issues) > 0 {
		return report, nil
	}
	attachment, errs := s.draftAttachment(kind, obj.Metadata, obj.Spec, true)
	for _, e := range errs {
		report.addIssue(e.Field, e.ErrorBody())
	}
	if len(report.Issues) > 0 {
		return report, nil
	}
	coverage, err := s.estimateCoverage(ctx, kind, obj.Metadata, attachment)
	if err != nil {
		return nil, err
	}
	report.Coverage = coverage
	return report, nil
}

func (r *draftReport) addIssue(path, message string) {
	line := r.lines[path]
	for parent := path; line == 0; {
		i := strings.LastIndexAny(parent, ".[")
		if i < 0 {
			break
		}
		parent = parent[:i]
		line = r.lines[parent]
	}
	if line == 0 {
		line = 1
	}
	r.Issues = append(r.Issues, draftIssue{path, message, line})
}

func parseDraft(source string, report *draftReport) draftObject {
	var doc yamlv3.Node
	dec := yamlv3.NewDecoder(strings.NewReader(source))
	if err := dec.Decode(&doc); err != nil {
		report.addIssue("YAML", err.Error())
		if m := yamlLine.FindStringSubmatch(err.Error()); len(m) > 0 {
			if line, parseErr := strconv.Atoi(m[1]); parseErr == nil {
				report.Issues[0].Line = line
			}
		}
		return draftObject{}
	}
	var extra yamlv3.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		report.addIssue("YAML", "expected one YAML document")
		return draftObject{}
	}
	sourceLines(doc.Content[0], "", report.lines)
	raw, err := yaml.YAMLToJSONStrict([]byte(source))
	if err != nil {
		report.addIssue("YAML", err.Error())
		return draftObject{}
	}
	var obj draftObject
	strict, err := kjson.UnmarshalStrict(raw, &obj)
	if err != nil {
		report.addIssue("YAML", err.Error())
		return draftObject{}
	}
	for _, e := range strict {
		path := "YAML"
		if f, ok := errors.AsType[kjson.FieldError](e); ok {
			path = f.FieldPath()
		}
		report.addIssue(path, e.Error())
	}
	return obj
}

func validateDraftIdentity(obj draftObject, report *draftReport) resourceType {
	var kind resourceType
	for _, typ := range resourceTypes {
		if typ.Kind == obj.Kind {
			kind = typ
			break
		}
	}
	if kind.Kind == "" {
		report.addIssue("kind", "unsupported policy kind")
	}
	if obj.APIVersion != agents.GroupVersion.String() {
		report.addIssue("apiVersion", "expected "+agents.GroupVersion.String())
	}
	if err := validName(obj.Metadata.Name); err != nil {
		report.addIssue("metadata.name", err.Error())
	}
	ns := obj.Metadata.Namespace
	if kind.Namespaced {
		if problems := kubevalidation.IsDNS1123Label(ns); len(problems) > 0 {
			report.addIssue("metadata.namespace", "a valid namespace is required")
		}
	} else if kind.Kind != "" && ns != "" {
		report.addIssue("metadata.namespace", "cluster-scoped policies must omit namespace")
	}
	if obj.Spec == nil {
		report.addIssue("spec", "expected an object")
	}
	return kind
}

// sourceLines indexes field paths without expanding aliases in the source editor.
func sourceLines(node *yamlv3.Node, path string, lines map[string]int) {
	switch node.Kind {
	case yamlv3.MappingNode:
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			child := key.Value
			if path != "" {
				child = path + "." + child
			}
			lines[child] = key.Line
			sourceLines(node.Content[i+1], child, lines)
		}
	case yamlv3.SequenceNode:
		for i, child := range node.Content {
			p := fmt.Sprintf("%s[%d]", path, i)
			lines[p] = child.Line
			sourceLines(child, p, lines)
		}
	}
}

func checkDraftSchema(ctx context.Context, raw json.RawMessage, spec map[string]any) (field.ErrorList, error) {
	var external extv1.JSONSchemaProps
	if err := json.Unmarshal(raw, &external); err != nil {
		return nil, err
	}
	var internal ext.JSONSchemaProps
	if err := extv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(&external, &internal, nil); err != nil {
		return nil, err
	}
	shape, err := structural.NewStructural(&internal)
	if err != nil {
		return nil, err
	}
	defaulting.Default(spec, shape)
	validator, _, err := crdvalidation.NewSchemaValidator(&internal)
	if err != nil {
		return nil, err
	}
	path := field.NewPath("spec")
	issues := crdvalidation.ValidateCustomResource(path, spec, validator)
	issues = append(issues, listtype.ValidateListSetsAndMaps(path, shape, spec)...)
	if len(issues) == 0 {
		rules := schemacel.NewValidator(shape, false, celconfig.PerCallLimit)
		extra, _ := rules.Validate(ctx, path, shape, spec, nil, celconfig.RuntimeCELCostBudget)
		issues = append(issues, extra...)
	}
	return issues, nil
}

func (s *Server) draftAttachment(
	kind resourceType,
	meta metav1.ObjectMeta,
	spec map[string]any,
	check bool,
) (*policy.PolicyAttachment, field.ErrorList) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, field.ErrorList{field.Invalid(field.NewPath("spec"), nil, err.Error())}
	}
	var traffic agents.TrafficPolicySpec
	var profile agents.SecurityProfileSpec
	isTraffic := strings.HasSuffix(kind.Kind, "TrafficPolicy")
	var target any = &profile
	if isTraffic {
		target = &traffic
	}
	strict, err := kjson.UnmarshalStrict(raw, target)
	var issues field.ErrorList
	path := field.NewPath("spec")
	if err != nil {
		issues = append(issues, field.Invalid(path, nil, err.Error()))
	}
	for _, e := range strict {
		at := path
		if f, ok := errors.AsType[kjson.FieldError](e); ok {
			at = path.Child(f.FieldPath())
		}
		issues = append(issues, field.Invalid(at, field.OmitValueType{}, e.Error()))
	}
	if len(issues) > 0 {
		return nil, issues
	}
	var attachment *policy.PolicyAttachment
	if isTraffic {
		if check {
			issues = policy.ValidateTrafficPolicy(traffic)
		}
		if len(issues) == 0 {
			a, e := policy.TrafficPolicyAttachment(
				model.TrafficPolicy{
					Name:      meta.Name,
					Namespace: meta.Namespace,
					Global:    !kind.Namespaced,
					Spec:      traffic,
				},
				s.rootNamespace,
			)
			attachment, err = &a, e
		}
	} else {
		p := model.SecurityProfile{Name: meta.Name, Namespace: meta.Namespace, Global: !kind.Namespaced, Spec: profile}
		if check {
			issues = validation.ValidateSecurityProfile(p)
		}
		if len(issues) == 0 {
			attachment, err = policy.SecurityProfileAttachment(p)
		}
	}
	if err != nil {
		issues = append(issues, field.Invalid(path.Child("selector"), nil, err.Error()))
	}
	return attachment, issues
}

func (s *Server) estimateCoverage(
	ctx context.Context,
	kind resourceType,
	meta metav1.ObjectMeta,
	after *policy.PolicyAttachment,
) (*draftCoverage, error) {
	coverage := &draftCoverage{
		Namespace:   meta.Namespace,
		AfterGlobal: after.Target.Global,
		After:       metav1.FormatLabelSelector(&after.Target.Selector),
		Pods:        []draftPod{},
	}
	current, err := s.client.Resource(kind.gvr()).Namespace(meta.Namespace).Get(ctx, meta.Name, metav1.GetOptions{})
	var before *policy.PolicyAttachment
	if err == nil {
		spec, ok := current.Object["spec"].(map[string]any)
		if !ok {
			return nil, errors.New("stored policy has no spec")
		}
		var issues field.ErrorList
		before, issues = s.draftAttachment(kind, meta, map[string]any{"selector": spec["selector"]}, false)
		if len(issues) > 0 {
			return nil, fmt.Errorf("stored policy: %w", issues.ToAggregate())
		}
		coverage.Existing = true
		coverage.BeforeGlobal = before.Target.Global
		coverage.Before = metav1.FormatLabelSelector(&before.Target.Selector)
	} else if !apierrors.IsNotFound(err) {
		return nil, err
	}
	ns := meta.Namespace
	if coverage.AfterGlobal || coverage.BeforeGlobal {
		ns = ""
	}
	pods := s.metadata.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	opts := metav1.ListOptions{Limit: 500}
	for {
		page, err := pods.List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, pod := range page.Items {
			workload := model.Workload{Namespace: pod.Namespace, Labels: pod.Labels}
			was := before != nil && before.Selects(workload)
			now := after.Selects(workload)
			row := draftPod{Namespace: pod.Namespace, Name: pod.Name, Labels: pod.Labels}
			switch {
			case now && was:
				row.Change = "retained"
				coverage.Retained++
			case now:
				row.Change = "added"
				coverage.Added++
			case was:
				row.Change = "removed"
				coverage.Removed++
			default:
				continue
			}
			coverage.Pods = append(coverage.Pods, row)
		}
		opts.Continue = page.GetContinue()
		if opts.Continue == "" {
			break
		}
	}
	sort.Slice(coverage.Pods, func(i, j int) bool {
		a, b := coverage.Pods[i], coverage.Pods[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	return coverage, nil
}
