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
package securityprofile

import (
	"encoding/json"
	"testing"

	api "github.com/openkruise/agents-api/agents/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/block"
	proxyfilter "github.com/openkruise/agentio/extensions/epe/pkg/filters/proxy"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/registry/kubernetes/kruise"
)

func TestTLSOnlyProxyDoesNotRequireEPEToEnableSNIForwarding(t *testing.T) {
	oldSNI := features.EnableSNITrafficPolicy
	features.EnableSNITrafficPolicy = false
	t.Cleanup(func() { features.EnableSNITrafficPolicy = oldSNI })
	var spec api.SecurityProfileSpec
	if err := json.Unmarshal(
		[]byte(
			`{"rules":[{"match":[{"domains":["origin.test"]}],"actions":{"tls":{"action":"Passthrough"},"proxy":{"url":"https://proxy.test:8443"}}},{"actions":{"block":{}}}]}`,
		),
		&spec,
	); err != nil {
		t.Fatal(err)
	}
	p, err := NewProfile(&metav1.ObjectMeta{Name: "profile", Namespace: "ns", UID: "uid"}, &spec)
	if err != nil || len(p.Rules) != 1 || p.hasProxyRules {
		t.Fatalf("TLS proxy altered ordinary HTTP policy: %v", err)
	}
	rules, err := json.Marshal(spec.Rules)
	if err != nil {
		t.Fatal(err)
	}
	p, err = NewSandboxProfile(
		&metav1.ObjectMeta{
			Name:        "sandbox",
			Namespace:   "ns",
			UID:         "uid",
			Annotations: map[string]string{AnnotationSecurityRules: string(rules)},
		},
	)
	if err != nil || len(p.Rules) != 1 || p.hasProxyRules {
		t.Fatalf("inline TLS proxy altered ordinary HTTP policy: %v", err)
	}
}

func TestProxyProjection(t *testing.T) {
	regs, err := filter.Build(proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"proxy":{"url":"http://proxy.example:80"}}`,
		`{"proxy":{"url":"socks5://proxy.example:1080"}}`,
		`{"proxy":{}}`,
		`{"proxy":{"url":"direct"}}`,
		`{"proxy":{"url":"http://proxy.example:80"},"block":{}}`,
		`{"proxy":{"url":"http://proxy.example:80"},"bypass":true}`,
	} {
		t.Run(raw, func(t *testing.T) {
			var actions api.SecurityRuleActions
			if err := json.Unmarshal([]byte(raw), &actions); err != nil {
				t.Fatal(err)
			}
			p := &Profile{Rules: []Rule{{Name: "proxy", Actions: actions}}}
			err := p.Project(regs)
			valid := raw == `{"proxy":{"url":"http://proxy.example:80"}}`
			if (err == nil) != valid {
				t.Fatalf("projection err=%v valid=%v", err, valid)
			}
		})
	}
}

func TestSandboxProxyProjectionAndLaterDenial(t *testing.T) {
	regs, err := filter.Build(block.Definition(), proxyfilter.Definition())
	if err != nil {
		t.Fatal(err)
	}
	rules := `[{"name":"proxy","match":[{"domains":["example.com"]}],"actions":{"proxy":{"url":"http://proxy.example:80"}}},{"name":"second","match":[{"domains":["example.com"]}],"actions":{"proxy":{"url":"https://second.example:443"}}}]`
	for _, key := range []string{AnnotationSecurityRules, kruise.AnnotationSecurityProfile} {
		t.Run(key, func(t *testing.T) {
			raw := rules
			if key == kruise.AnnotationSecurityProfile {
				raw = `{"rules":` + rules + `}`
			}
			obj := &metav1.PartialObjectMetadata{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "inline",
					Namespace:   "tenant",
					UID:         "source-uid",
					Annotations: map[string]string{key: raw},
				},
			}
			profile, err := NewSandboxProfile(obj)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(model.HTTPPolicyFor(profile.Spec))
			if err != nil {
				t.Fatal(err)
			}
			xds, err := FromXDS(
				&securityv1.SecurityProfile{Name: "inline", Namespace: "tenant", Uid: "source-uid", PolicyJson: data},
				"sandbox-uid",
				regs,
			)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []*Profile{profile, xds} {
				if p.Meta.Match != MatchSandbox || p.Meta.SourceIdentity.UID != "source-uid" ||
					p.Selector.Matches(nil) {
					t.Fatalf("inline identity changed: %+v", p.Meta)
				}
				if err := p.Project(regs); err != nil {
					t.Fatal(err)
				}
				request := testRequest("example.com")
				resolution, err := NewResolver(
					benchStore{profiles: []*Profile{p}},
					regs,
					nil,
					nil,
				)(
					t.Context(),
					subject.Subject{},
					request,
				)
				if err != nil || !resolution.ProxyManaged {
					t.Fatalf("resolve: %+v %v", resolution, err)
				}
				stream := &filter.Stream{RequestContext: filter.RequestContext{Request: *request}}
				result, err := engine.NewEngine(regs, 0).EvalRequestHeaders(t.Context(), stream, resolution.Units)
				if err != nil || result.Route == nil || result.Route.Proxy == nil {
					t.Fatalf("proxy selection missing: %+v %v", result, err)
				}
				selection := result.Route.Proxy
				if selection.URL != "http://proxy.example:80" {
					t.Fatalf("first inline proxy selection lost: %+v", selection)
				}
				// Appending a later Block must still prevent forwarding.
				denied := p.Spec.DeepCopy()
				denied.Rules = append(
					denied.Rules,
					api.SecurityRule{
						Name:    "deny",
						Match:   []api.RuleMatch{{Domains: []string{"example.com"}}},
						Actions: api.SecurityRuleActions{Block: &api.BlockAction{}},
					},
				)
				blocked, err := newProfile(p.Meta, denied)
				if err != nil {
					t.Fatal(err)
				}
				if err := blocked.Project(regs); err != nil {
					t.Fatal(err)
				}
				resolution, err = NewResolver(
					benchStore{profiles: []*Profile{blocked}},
					regs,
					nil,
					nil,
				)(
					t.Context(),
					subject.Subject{},
					request,
				)
				if err != nil {
					t.Fatal(err)
				}
				stream = &filter.Stream{RequestContext: filter.RequestContext{Request: *request}}
				result, err = engine.NewEngine(regs, 0).EvalRequestHeaders(t.Context(), stream, resolution.Units)
				if err != nil || result.Disposition != engine.DispositionBlocked || result.Route != nil {
					t.Fatalf("later inline denial did not clear selection: %+v %v", result, err)
				}
			}
		})
	}
}
