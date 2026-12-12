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
	"strings"
	"testing"

	api "github.com/openkruise/agents-api/agents/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1 "github.com/openkruise/agentio/api/security/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/bypass"
	proxyfilter "github.com/openkruise/agentio/extensions/epe/pkg/filters/proxy"
	"github.com/openkruise/agentio/pkg/features"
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
	if err != nil || len(p.Rules) != 1 {
		t.Fatalf("TLS proxy altered ordinary HTTP policy: %v", err)
	}
}

func TestProxyProjection(t *testing.T) {
	regs, err := filter.Build(bypass.Definition(), proxyfilter.Definition())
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
			p, err := newProfile(Meta{Name: "proxy"}, &api.SecurityProfileSpec{Rules: []api.SecurityRule{{
				Match:   []api.RuleMatch{{Domains: []string{"origin.test"}}},
				Actions: actions,
			}}})
			if err == nil {
				err = p.Project(regs)
			}
			valid := raw == `{"proxy":{"url":"http://proxy.example:80"}}` ||
				raw == `{"proxy":{"url":"http://proxy.example:80"},"bypass":true}`
			if (err == nil) != valid {
				t.Fatalf("projection err=%v valid=%v", err, valid)
			}
		})
	}
}

func TestSandboxProfilesRejectProxy(t *testing.T) {
	const message = "proxy is not supported in Sandbox inline policies"
	const httpRule = `{"name":"proxy","match":[{"domains":["example.com"]}],"actions":{"proxy":{"url":"http://proxy.example:80"}}}`
	const tlsRule = `{"name":"proxy","match":[{"domains":["example.com"]}],"actions":{"tls":{"action":"Passthrough"},"proxy":{"url":"https://proxy.example:443"}}}`
	for key, raw := range map[string]string{
		AnnotationSecurityRules:          `[` + httpRule + `]`,
		kruise.AnnotationSecurityProfile: `{"rules":[` + tlsRule + `]}`,
	} {
		t.Run(key, func(t *testing.T) {
			obj := &metav1.PartialObjectMetadata{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "inline",
					Namespace:   "tenant",
					UID:         "source-uid",
					Annotations: map[string]string{key: raw},
				},
			}
			if _, err := NewSandboxProfile(obj); err == nil || !strings.Contains(err.Error(), message) {
				t.Fatalf("expected inline proxy rejection, got %v", err)
			}
		})
	}
	t.Run("xDS", func(t *testing.T) {
		regs, err := filter.Build(proxyfilter.Definition())
		if err != nil {
			t.Fatal(err)
		}
		profile := &securityv1.SecurityProfile{
			Name:       "inline",
			Namespace:  "tenant",
			Uid:        "source-uid",
			PolicyJson: []byte(`{"rules":[` + httpRule + `]}`),
		}
		if _, err := FromXDS(profile, "sandbox-uid", regs); err == nil || !strings.Contains(err.Error(), message) {
			t.Fatalf("expected inline proxy rejection, got %v", err)
		}
		if _, err := FromXDS(profile, "", regs); err != nil {
			t.Fatalf("expected the standalone proxy profile to load: %v", err)
		}
	})
}
