// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
// profile.go is the compiled SecurityProfile: the Meta identity subset
// distilled from a SecurityProfile / GlobalSecurityProfile CRD together
// with its pre-parsed label selector and pre-compiled rule matchers, so the
// request hot path skips selector and regex re-parsing on every match. The
// original CRD object is intentionally not retained.
//
// Matching stays CRD-typed on purpose: only the actions half of a rule is
// pluggable, so there is no neutral matching vocabulary to factor out —
// matching belongs to the API, action configuration belongs to the filters.
package securityprofile

import (
	"fmt"
	"sort"

	securityv1 "github.com/openkruise/agentio/api/security/v1"

	v1alpha1 "github.com/openkruise/agents-api/agents/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"

	"github.com/openkruise/agentio/extensions/epe/pkg/audit"
	"github.com/openkruise/agentio/extensions/epe/pkg/httpreq"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/policy"
)

// Rule holds pre-compiled match conditions for a single CRD rule.
// Audits holds the rule-level audit entries compiled once at write time so the
// request hot path reuses them without recompiling.
type Rule struct {
	Name    string
	Actions v1alpha1.SecurityRuleActions
	Matches policy.HTTPMatches
	Audits  []*audit.Audit
}

// matchInput borrows the request maps for the duration of policy evaluation.
func matchInput(req *httpreq.HTTPRequest) policy.HTTPMatchInput {
	return policy.HTTPMatchInput{
		Host:    req.Host,
		Port:    req.Port,
		Path:    req.Path,
		Method:  req.Method,
		Scheme:  req.Scheme,
		Headers: req.Headers,
		Query:   req.Query,
	}
}

// MatchesRequest returns true if the request matches ANY of this rule's conditions.
func (cr *Rule) MatchesRequest(req *httpreq.HTTPRequest) bool {
	return cr.MatchingIndex(req) >= 0
}

// MatchingIndex returns the zero-based index of the first match clause that
// satisfies req, or -1 when no entry matches. Equivalent in trigger
// semantics to MatchesRequest but exposes which match fired so callers
// can attribute the decision (used by the audit stream logger to rebuild
// MatchedCriteria without re-running the matcher).
func (cr *Rule) MatchingIndex(req *httpreq.HTTPRequest) int {
	input := matchInput(req)
	return cr.Matches.MatchingIndex(&input)
}

// compileRules compiles all rules from a Profile spec into Rules. The first
// matcher that fails to compile rejects the whole profile: a partially
// compiled profile would apply some of its author's intent and silently drop
// the rest.
func compileRules(rules []v1alpha1.SecurityRule) ([]Rule, error) {
	compiled := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		if _, err := policy.ValidateTLSAndProxyRule(rule); err != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.Name, err)
		}
		if rule.Actions.TLS != nil {
			continue
		}
		matches, err := policy.CompileHTTPMatches(rule)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, Rule{Name: rule.Name, Actions: rule.Actions, Matches: matches})
	}
	return compiled, nil
}

// Meta holds the subset of a v1alpha1.SecurityProfile /
// v1alpha1.GlobalSecurityProfile object retained after compilation:
// identity (for logging, audit context, metrics) and ordering keys (for
// deterministic evaluation order). The raw typed CRD object is
// intentionally not kept, so both the namespace-scoped and cluster-scoped
// variants collapse to the same in-memory representation.
type Meta struct {
	Name string
	// SourceIdentity prevents a recreated Sandbox from inheriting its predecessor's rules.
	SourceIdentity model.SourceIdentity
	// SandboxUID identifies the execution unit, independently of the source object.
	SandboxUID string
	// Namespace is empty for cluster-scoped GlobalSecurityProfile objects.
	Namespace         string
	CreationTimestamp metav1.Time
	Priority          int32
	// Version is the source object's resourceVersion, carried for admin
	// output and for identifying which version of a profile is installed.
	Version string
	// AdmissionRevision orders accepted candidates while their collection publishes asynchronously.
	AdmissionRevision uint64 `json:"-"`
	// Match says how this profile is selected for a workload. It is the only
	// difference the store draws between policy sources, and it doubles as a
	// key discriminator: a Sandbox and a SecurityProfile in one namespace may
	// share a name and even a resourceVersion, so anything keyed on
	// namespace/name must include it to stay collision-free.
	Match MatchMode
}

// MatchMode says how the store selects a profile for a workload. Keep it small: it
// sits in the snapshot's map key, which is copied whole on every write.
type MatchMode uint8

const (
	// MatchSelector matches workloads by label selector — SecurityProfile and
	// GlobalSecurityProfile.
	MatchSelector MatchMode = iota
	// MatchSandbox matches exactly one Sandbox by its verified identity: the rules a
	// Sandbox carries in its annotation. Such a profile is never matched by
	// labels, which a workload can influence.
	MatchSandbox
)

// String names the match mode in internal resource keys and diagnostic logs.
func (m MatchMode) String() string {
	if m == MatchSandbox {
		return "sandbox"
	}
	return "selector"
}

// Profile is the in-memory representation of a Profile or
// GlobalSecurityProfile with its label selector, rule regexps, and audit
// entries compiled once at write time.
type Profile struct {
	SNIPolicy *securityv1.SNIPolicy `json:"-"`
	TCPPolicy *securityv1.TCPPolicy `json:"-"`
	Meta      Meta
	Selector  labels.Selector
	Rules     []Rule         // parallel to the source Spec.Rules
	Audits    []*audit.Audit // spec-level compiled audit entries
	// Spec retains the immutable profile spec for input resolution and inspection.
	Spec *v1alpha1.SecurityProfileSpec `json:"-"`
	// Projections holds each rule's per-filter configuration, parallel to
	// Rules, built once by Project when the collection item is compiled. It
	// lives on the profile so the compiled objects a rule needs share the
	// profile version's lifetime: nothing on the request path compiles a
	// second copy, and nothing outlives the version it belongs to.
	//
	// Never serialized: krt's debug handler marshals collection outputs
	// verbatim, and these configs hold compiled templates whose parse trees are
	// exported all the way down.
	Projections []RuleProjection `json:"-"`
	// projectedAgainst fingerprints the filter chain Projections was built
	// against, so the binder can refuse a profile projected against another.
	projectedAgainst string
	// Inputs is the immutable, profile-scoped snapshot resolved while the
	// profile's krt collection item is compiled. Each value is a
	// map[string]string sourced from either inline data or a ConfigMap.
	Inputs map[string]any
	// InputsError is set when the declared inputs could not be resolved (for
	// example a referenced ConfigMap does not exist). Unlike CompileError it
	// does not reject the profile: rules install and enforce normally, and
	// only evaluations that read inputs fail — resolved through the consuming
	// action's failure policy. It also deliberately supersedes any previously
	// resolved values, so a deleted ConfigMap makes the inputs unavailable
	// instead of silently serving stale security-sensitive data.
	InputsError string
	// CompileError is populated only on identity-bearing invalid collection
	// items. The profile store uses such items to retain the prior effective
	// profile instead of treating an invalid update as a deletion.
	CompileError string
}

// ResourceName implements krt.ResourceNamer so compiled profiles can be held
// in krt collections. Cluster-scoped GlobalSecurityProfiles (empty namespace)
// key by bare name and namespaced SecurityProfiles key by namespace/name, so
// the two scopes can never collide inside a joined collection. Sandbox-matched
// profiles carry a mode prefix on top: a Sandbox and a
// SecurityProfile in the same namespace can share a name, and without the
// prefix one would silently replace the other in a joined collection.
func (sp Profile) ResourceName() string {
	name := sp.Meta.Name
	if sp.Meta.Namespace != "" {
		name = sp.Meta.Namespace + "/" + sp.Meta.Name
	}
	if sp.Meta.Match != MatchSelector {
		return sp.Meta.Match.String() + "/" + name
	}
	return name
}

// NewProfile converts a SecurityProfile / GlobalSecurityProfile into
// a *Profile with a pre-parsed label selector and pre-compiled
// rule regexps and audit entries. The scope difference between the two CRD
// variants is erased here: obj supplies identity via metav1.Object and spec
// supplies the shared SecurityProfileSpec, so the rest of the pipeline treats
// both uniformly.
//
// Returns an error if the selector is invalid, any matcher regex fails to
// compile, or any audit entry fails to compile. The caller rejects that
// candidate; the profile store may continue serving LKG.
func NewProfile(obj metav1.Object, spec *v1alpha1.SecurityProfileSpec) (*Profile, error) {
	selector, err := metav1.LabelSelectorAsSelector(&spec.Selector)
	if err != nil {
		return nil, err
	}
	meta := Meta{
		SourceIdentity:    model.SourceIdentity{UID: string(obj.GetUID())},
		Name:              obj.GetName(),
		Namespace:         obj.GetNamespace(),
		CreationTimestamp: obj.GetCreationTimestamp(),
		Priority:          ptr.Deref(spec.Priority, v1alpha1.DefaultSecurityProfilePriority),
		Version:           obj.GetResourceVersion(),
	}
	profile, err := newProfile(meta, spec)
	if err != nil {
		return nil, err
	}
	sni, err := policy.CompileSNIRules(spec.Rules)
	if err != nil {
		return nil, err
	}
	profile.SNIPolicy = sni
	profile.Selector = selector
	return profile, nil
}

func newProfile(meta Meta, spec *v1alpha1.SecurityProfileSpec) (*Profile, error) {
	if meta.Match == MatchSandbox {
		if err := policy.ValidateSandboxProxyRules(spec.Rules); err != nil {
			return nil, err
		}
	}
	if err := ValidateInputs(meta.Namespace, spec.Inputs); err != nil {
		return nil, err
	}
	rules, err := compileRules(spec.Rules)
	if err != nil {
		return nil, err
	}
	tcp, err := policy.CompileTCPRules(spec.TCPRules)
	if err != nil {
		return nil, err
	}
	sp := &Profile{
		TCPPolicy: tcp,
		Meta:      meta,
		Spec:      spec,
		Rules:     rules,
	}
	if err := sp.compileAudits(spec); err != nil {
		return nil, err
	}
	return sp, nil
}

// ValidateInputs checks input declarations without accessing Kubernetes.
func ValidateInputs(namespace string, inputs []v1alpha1.SecurityProfileInput) error {
	for _, input := range inputs {
		if (input.Inline != nil) == (input.ConfigMap != nil) {
			return fmt.Errorf("input %q must set exactly one source", input.Name)
		}
		if input.ConfigMap != nil && input.ConfigMap.Namespace == "" && namespace == "" {
			return fmt.Errorf("ConfigMap input %q requires an explicit namespace for a global profile", input.Name)
		}
	}
	return nil
}

// InvalidProfile returns an identity-bearing collection item for a source
// object that failed compilation. It is never eligible for matching; the
// profile store recognizes CompileError and retains any last-known-good
// profile under the same identity.
func InvalidProfile(obj metav1.Object, spec *v1alpha1.SecurityProfileSpec, err error) *Profile {
	message := "invalid profile"
	if err != nil {
		message = err.Error()
	}
	return &Profile{
		Meta: Meta{
			Name:              obj.GetName(),
			Namespace:         obj.GetNamespace(),
			CreationTimestamp: obj.GetCreationTimestamp(),
			Priority:          ptr.Deref(spec.Priority, v1alpha1.DefaultSecurityProfilePriority),
			Version:           obj.GetResourceVersion(),
		},
		CompileError: message,
	}
}

// compileAudits pre-compiles every audit entry on the profile — both the
// spec-level Audit list and any rule-level overrides — attaching the results
// to the Profile and its Rules. It returns the first
// compilation error so the caller can drop the whole profile.
func (sp *Profile) compileAudits(spec *v1alpha1.SecurityProfileSpec) error {
	if len(spec.Audit) > 0 {
		specCompiled, err := compileAuditList(spec.Audit)
		if err != nil {
			return fmt.Errorf("spec: %w", err)
		}
		sp.Audits = specCompiled
	}
	for i := range sp.Rules {
		cr := &sp.Rules[i]
		if len(cr.Actions.Audit) == 0 {
			continue
		}
		ruleCompiled, err := compileAuditList(cr.Actions.Audit)
		if err != nil {
			return fmt.Errorf("rule %q: %w", cr.Name, err)
		}
		cr.Audits = ruleCompiled
	}
	return nil
}

// SortProfiles sorts a slice of Profile pointers in evaluation order:
// lower priority first, then earlier creationTimestamp, then name ascending,
// then namespace ascending. This is the canonical ordering used throughout the
// EPE pipeline (profile store snapshot build, admin debug output,
// ext-proc request evaluation).
//
// Namespace is the final tie-break so the comparator is a total order: a
// cluster-scoped GlobalSecurityProfile (empty namespace) and a namespaced
// Profile can share the same name, priority (default 1000), and
// second-precision creationTimestamp. Without this key sort.Slice (unstable)
// would leave their relative order — and thus which action wins — undefined.
// Empty namespace sorts first, so an exact-tie global profile is evaluated
// before its namespaced namesake.
func SortProfiles(profiles []*Profile) {
	sort.Slice(profiles, func(i, j int) bool {
		pi, pj := profiles[i].Meta.Priority, profiles[j].Meta.Priority
		if pi != pj {
			return pi < pj
		}
		ci, cj := profiles[i].Meta.CreationTimestamp, profiles[j].Meta.CreationTimestamp
		if !ci.Equal(&cj) {
			return ci.Before(&cj)
		}
		if profiles[i].Meta.Name != profiles[j].Meta.Name {
			return profiles[i].Meta.Name < profiles[j].Meta.Name
		}
		return profiles[i].Meta.Namespace < profiles[j].Meta.Namespace
	})
}
