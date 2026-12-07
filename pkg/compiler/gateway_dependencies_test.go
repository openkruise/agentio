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

package compiler

import (
	"encoding/json"
	"slices"
	"testing"

	udpatypev1 "github.com/cncf/xds/go/udpa/type/v1"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	agents "github.com/openkruise/agents-api/agents/v1alpha1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
)

func TestGatewayExtProcDependenciesFollowOverrides(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	options := krt.NewOptionsBuilder(stop, "", nil)
	inputs := validCompilerInputs(stop)
	declarations := []model.Gateway{
		{Namespace: "demo", Name: "inherit", Config: &configv1.EgressGateway{}},
		{
			Namespace: "demo",
			Name:      "override",
			Config:    &configv1.EgressGateway{ExtProc: &configv1.ExtProcProvider{Service: "own.demo.svc"}},
		},
		{Namespace: "demo", Name: "disabled", Config: &configv1.EgressGateway{ExtProc: &configv1.ExtProcProvider{}}},
	}
	gateways := krt.NewMutableCollection[model.Gateway](nil, declarations, options.WithName("gateways")...)
	config := gatewayGlobalExtProc{Provider: &configv1.ExtProcProvider{Service: "global.demo.svc"}}
	initial := config
	global := krt.NewStatic(&initial, true, options.WithName("global")...)
	authorizationConfig := krt.NewStatic(&configuration{}, true, options.WithName("configuration")...)
	publish := func() {
		next := config
		global.Set(&next)
	}
	resources := newGatewayResources(
		inputs,
		newBaseIndexes(inputs),
		global,
		authorizationConfig,
		gateways.AsCollection(),
		newGatewayProxyRequirement(
			krt.NewStaticCollection[model.Resource](nil, nil, options.WithName("profiles")...),
			krt.NewStaticCollection[model.Resource](nil, nil, options.WithName("sandboxes")...),
			options.WithName,
		),
		newFailureRecorder(),
		options.WithName,
	)
	testutil.Eventually(t, resources.HasSynced, "gateway resources synced")
	settle()
	count := func() uint64 { return resources.Metadata()["recomputeTotal"].(uint64) }
	host := func(gateway, cluster string) string {
		t.Helper()
		resource := resources.GetKey(gatewayResourceName(model.ClusterType, "demo/"+gateway, cluster))
		if resource == nil {
			return ""
		}
		value := &clusterv3.Cluster{}
		if err := resource.Value.UnmarshalTo(value); err != nil {
			t.Fatal(err)
		}
		return value.GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints()[0].GetEndpoint().
			GetAddress().
			GetSocketAddress().
			GetAddress()
	}
	before := count()
	config.Provider = &configv1.ExtProcProvider{Service: "global-new.demo.svc"}
	publish()
	testutil.Eventually(
		t,
		func() bool { return host("inherit", networking.ExtProcCluster) == "global-new.demo.svc" },
		"inherited primary updated",
	)
	settle()
	if got := count() - before; got != 1 {
		t.Fatalf("primary change rebuilt %d gateways, want only inherited gateway", got)
	}
	if host("override", networking.ExtProcCluster) != "own.demo.svc" ||
		host("disabled", networking.ExtProcCluster) != "" {
		t.Fatal("global primary change altered override or disabled gateway")
	}
	for _, service := range []string{"audit.demo.svc", "audit-new.demo.svc", ""} {
		before = count()
		config.Additional = nil
		if service != "" {
			config.Additional = []*configv1.ExtProcProvider{{Name: "audit", Service: service}}
		}
		publish()
		testutil.Eventually(t, func() bool {
			return host("inherit", "agentio.additional-ext-proc.audit") == service &&
				host("override", "agentio.additional-ext-proc.audit") == service
		}, "additional processor add/update/removal reached both enabled gateways")
		settle()
		if got := count() - before; got != 2 {
			t.Fatalf("additional change rebuilt %d gateways, want inherited and override", got)
		}
		if host("disabled", "agentio.additional-ext-proc.audit") != "" {
			t.Fatal("disabled gateway received additional processor")
		}
	}
	// Switching the override back to inheritance must restore its primary dependency.
	inherited := declarations[1]
	inherited.Config = proto.Clone(inherited.Config).(*configv1.EgressGateway)
	inherited.Config.ExtProc = nil
	gateways.ConditionalUpdateObject(inherited)
	testutil.Eventually(
		t,
		func() bool { return host("override", networking.ExtProcCluster) == "global-new.demo.svc" },
		"override now inherits",
	)
	settle()
	before = count()
	config.Provider = &configv1.ExtProcProvider{Service: "global-last.demo.svc"}
	publish()
	testutil.Eventually(t, func() bool {
		return host("inherit", networking.ExtProcCluster) == "global-last.demo.svc" &&
			host("override", networking.ExtProcCluster) == "global-last.demo.svc"
	}, "primary dependency restored")
	settle()
	if got := count() - before; got != 2 {
		t.Fatalf("primary change rebuilt %d gateways after override removal, want 2", got)
	}
	for _, cidr := range []string{"192.0.2.0/24", "198.51.100.0/24", ""} {
		settings := &configv1.EgressAuthorization{}
		if cidr != "" {
			settings.DeniedCidrs = []string{cidr}
		}
		authorizationConfig.Set(&configuration{Config: &configv1.AgentioConfig{EgressAuthorization: settings}})
		testutil.Eventually(t, func() bool {
			for _, gateway := range declarations {
				resource := resources.GetKey(
					gatewayResourceName(
						model.RouteType,
						gateway.ResourceName()+"|agentio-egress",
						networking.HTTPForwardProxy,
					),
				)
				if resource == nil {
					return false
				}
				route := new(routev3.RouteConfiguration)
				if err := resource.Value.UnmarshalTo(route); err != nil {
					t.Fatal(err)
				}
				policy := new(udpatypev1.TypedStruct)
				if err := route.TypedPerFilterConfig["agentio.egress_authorization"].UnmarshalTo(policy); err != nil {
					t.Fatal(err)
				}
				values := policy.Value.GetFields()["filter_config"].GetStructValue().GetFields()["value"].GetStructValue()
				var denied []string
				for _, value := range values.GetFields()["denied_cidrs"].GetListValue().GetValues() {
					denied = append(denied, value.GetStringValue())
				}
				if !slices.Equal(denied, settings.EffectiveDeniedCIDRs()) {
					return false
				}
				legacy := resources.GetKey(
					gatewayResourceName(model.ClusterType, gateway.ResourceName(), networking.HTTPDynamicForwardProxy),
				)
				if (legacy != nil) != (cidr == "") {
					return false
				}
			}
			return true
		}, "egress authorization add/update/clear reached every gateway, including ext_proc disabled")
	}
}

// A legacy gateway cannot enforce the new proxy fields. Its existing variant
// remains available when proxy policy is absent and is withdrawn automatically
// for both shared and Sandbox-inline proxy policy.
func TestProxyPoliciesRequireCommunityVariantAndEPEVerdict(t *testing.T) {
	fixture := newIncrementalFixture(t, func(inputs *Inputs) {
		inputs.SandboxMode = true
		inputs.GatewayTrustBundle = nativeCertificate(t, "public").pem
	})
	fixture.agentioConfig.UpdateObject(
		model.AgentioConfiguration{
			Value: &configv1.AgentioConfig{
				EgressGateways: []*configv1.EgressGateway{{Namespace: "demo", Name: "proxy"}},
			},
		},
	)
	assertLegacy := func(want bool) {
		t.Helper()
		testutil.Eventually(t, func() bool {
			snapshot := currentSnapshot(t, fixture.compiler)
			_, community := snapshot.Get(
				model.ResourceKey{
					TypeURL: model.ClusterType,
					Name:    "demo/proxy|agentio-egress|" + networking.NativeProxyHTTP,
				},
			)
			_, legacy := snapshot.Get(
				model.ResourceKey{TypeURL: model.ClusterType, Name: "demo/proxy|" + networking.HTTPDynamicForwardProxy},
			)
			if !community || legacy != want {
				return false
			}
			for _, name := range []string{networking.HTTPForwardProxy, networking.TLSConnectOriginate} {
				resource, ok := snapshot.Get(
					model.ResourceKey{TypeURL: model.RouteType, Name: "demo/proxy|agentio-egress|" + name},
				)
				if !ok {
					return false
				}
				route := new(routev3.RouteConfiguration)
				if err := resource.Value.UnmarshalTo(route); err != nil {
					t.Fatal(err)
				}
				checkGuard := func(config *anypb.Any) bool {
					t.Helper()
					settings := new(udpatypev1.TypedStruct)
					if err := config.UnmarshalTo(settings); err != nil {
						t.Fatal(err)
					}
					value := settings.GetValue().GetFields()["filter_config"].GetStructValue().
						GetFields()["value"].GetStructValue().GetFields()["require_epe_verdict"]
					return value.GetBoolValue() == !want
				}
				if !checkGuard(route.GetTypedPerFilterConfig()["agentio.egress_authorization"]) {
					return false
				}
				if name == networking.HTTPForwardProxy {
					for _, host := range route.GetVirtualHosts() {
						for _, entry := range host.GetRoutes() {
							if entry.GetName() == "sandbox-connect" &&
								!checkGuard(entry.GetTypedPerFilterConfig()["agentio.egress_authorization"]) {
								return false
							}
						}
					}
				}
			}
			return true
		}, "proxy policy capability to update gateway variants")
	}
	assertLegacy(true)
	var spec agents.SecurityProfileSpec
	if err := json.Unmarshal(
		[]byte(`{"rules":[{"match":[{"schemes":["http"]}],"actions":{"proxy":{"url":"http://proxy.test:80"}}}]}`),
		&spec,
	); err != nil {
		t.Fatal(err)
	}
	shared := model.SecurityProfile{UID: "proxy", Name: "proxy", Namespace: "demo", Spec: spec}
	waitFailure := func(key string) {
		t.Helper()
		testutil.Eventually(t, func() bool { return fixture.compiler.Failures()[key] != "" }, key+" rejected")
		settle()
	}
	gateway := &configv1.AgentioConfig{EgressGateways: []*configv1.EgressGateway{{Namespace: "demo", Name: "proxy"}}}
	badGateway := proto.Clone(gateway).(*configv1.AgentioConfig)
	badGateway.EgressGateways[0].UpstreamTrustBundle = &configv1.UpstreamTrustBundle{
		AdditionalSources: []*configv1.UpstreamTrustSource{{
			Source: &configv1.UpstreamTrustSource_ConfigMapRef{
				ConfigMapRef: &configv1.TrustSourceReference{Name: "missing", Key: "ca.crt"},
			},
		}},
	}
	fixture.agentioConfig.UpdateObject(model.AgentioConfiguration{Value: badGateway})
	waitFailure("Gateway/demo/proxy")
	fixture.securityProfiles.UpdateObject(shared)
	assertLegacy(false)
	fixture.agentioConfig.UpdateObject(model.AgentioConfiguration{Value: gateway})
	testutil.Eventually(
		t,
		func() bool { return fixture.compiler.Failures()["Gateway/demo/proxy"] == "" },
		"gateway recovered",
	)
	invalid := shared
	invalid.Spec = agents.SecurityProfileSpec{}
	if err := json.Unmarshal(
		[]byte(`{"rules":[{"match":[{"domains":["*bad.example"]}]}]}`),
		&invalid.Spec,
	); err != nil {
		t.Fatal(err)
	}
	fixture.securityProfiles.UpdateObject(invalid)
	waitFailure("SecurityProfile/" + shared.ResourceName())
	assertLegacy(false)
	fixture.securityProfiles.DeleteObject(shared.ResourceName())
	assertLegacy(true)
	sandbox := model.Sandbox{
		UID:       "sandbox-proxy",
		Name:      "proxy",
		Namespace: "demo",
		Policies:  &model.SandboxPolicies{SecurityProfile: &spec},
	}
	fixture.sandboxes.UpdateObject(sandbox)
	assertLegacy(false)
	sandbox.Policies = &model.SandboxPolicies{InputError: "invalid annotation JSON"}
	fixture.sandboxes.UpdateObject(sandbox)
	waitFailure("SandboxPolicies/" + sandbox.UID)
	assertLegacy(false)
	fixture.sandboxes.DeleteObject(sandbox.ResourceName())
	assertLegacy(true)
}
