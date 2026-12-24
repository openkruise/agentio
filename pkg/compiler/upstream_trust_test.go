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
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	internalv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/internal/testutil"
	agentioconfig "github.com/openkruise/agentio/pkg/config"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
	"github.com/openkruise/agentio/pkg/security/pki"
)

func TestGatewayUpstreamTrustBundleUpdates(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	options := krt.NewOptionsBuilder(stop, "", nil)
	inputs := validCompilerInputs(stop)
	certs := make(map[string]string)
	var privateKey string
	var leaf string
	for _, name := range []string{"public", "old", "new", "proxy", "proxy-rotated"} {
		ca, err := pki.NewSelfSignedCA(name, 365*24*time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		certs[name] = string(ca.CertificatePEM())
		if name == "old" {
			privateKey = string(ca.PrivateKeyPEM())
			issued, err := ca.GenerateRSA(t.Context(), pki.LeafOptions{
				CommonName:  "service.example.com",
				DNSNames:    []string{"service.example.com"},
				CurrentTime: time.Now(),
				Lifetime:    time.Hour,
				Server:      true,
			})
			if err != nil {
				t.Fatal(err)
			}
			leaf = string(issued.CertificatePEM)
		}
	}
	inputs.GatewayTrustBundle = certs["public"]
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: inputs.RootNamespace, Name: "company-ca"},
		Data:       map[string]string{"ca.crt": certs["old"] + certs["public"]},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: inputs.RootNamespace, Name: "partner-ca"},
		Data:       map[string][]byte{"ca.crt": []byte(certs["new"])},
	}
	configMaps := krt.NewMutableCollection[*corev1.ConfigMap](
		nil,
		[]*corev1.ConfigMap{cm},
		options.WithName("configmaps")...)
	secrets := krt.NewMutableCollection[*corev1.Secret](nil, []*corev1.Secret{secret}, options.WithName("secrets")...)
	// Objects with the same names in the gateway namespace must not be used.
	wrongCM, wrongSecret := cm.DeepCopy(), secret.DeepCopy()
	wrongCM.Namespace, wrongSecret.Namespace = "demo", "demo"
	wrongCM.Data["ca.crt"], wrongSecret.Data["ca.crt"] = "invalid", []byte("invalid")
	configMaps.ConditionalUpdateObject(wrongCM)
	secrets.ConditionalUpdateObject(wrongSecret)
	inputs.ConfigMaps, inputs.Secrets = configMaps.AsCollection(), secrets.AsCollection()
	config, err := agentioconfig.ApplyAgentioConfig(`
egressGateways:
  - name: custom
    namespace: demo
    upstreamTrustBundle:
      additionalSources:
        - configMapRef:
            name: company-ca
            key: ca.crt
        - secretRef:
            name: partner-ca
            key: ca.crt
    proxyTrustBundle:
      additionalSources:
        - configMapRef:
            name: proxy-ca
  - name: default
    namespace: demo
`, &configv1.AgentioConfig{})
	if err != nil {
		t.Fatal(err)
	}
	customGateway := config.GetEgressGateways()[0]
	sources := customGateway.GetUpstreamTrustBundle().GetAdditionalSources()
	proxyRef := customGateway.GetProxyTrustBundle().GetAdditionalSources()[0].GetConfigMapRef()
	configurations := krt.NewMutableCollection[model.AgentioConfiguration](
		nil,
		nil,
		options.WithName("configurations")...)
	inputs.AgentioConfig = configurations.AsCollection()
	publish := func(version string) {
		configurations.ConditionalUpdateObject(model.AgentioConfiguration{
			ResourceVersion: version,
			Value:           proto.Clone(config).(*configv1.AgentioConfig),
		})
	}
	publish("initial")
	compiled, err := New(inputs, options)
	if err != nil {
		t.Fatal(err)
	}
	if !compiled.WaitUntilSynced(stop) {
		t.Fatal("compiler did not sync")
	}
	publicCAs := []string{certs["public"]}
	proxyCAs := publicCAs
	bundlesMatch := func(want ...string) bool {
		return gatewayHasTrust(t, compiled, "demo/custom", proxyCAs, want...) &&
			gatewayHasTrust(t, compiled, "demo/default", publicCAs, certs["public"])
	}
	assertBundle := func(want ...string) {
		t.Helper()
		testutil.Eventually(t, func() bool {
			return len(compiled.Failures()) == 0 && bundlesMatch(want...)
		}, "gateways to publish the expected origin and proxy CA bundles")
	}
	assertUpstreamTrustError := func(wantError string, wantOrigin ...string) {
		t.Helper()
		testutil.Eventually(t, func() bool {
			failures := compiled.Failures()
			return len(failures) == 1 && strings.Contains(failures["GatewayUpstreamTrust/demo/custom"], wantError) &&
				bundlesMatch(wantOrigin...)
		}, "upstream trust failure to keep both gateways published with the expected CA bundles")
	}
	const invalidProxyKey = "proxyTrustBundle.additionalSources[0].configMapRef.key must be a non-empty data key"
	const missingProxySource = `proxyTrustBundle.additionalSources[0]: ConfigMap agentio-system/proxy-ca key "ca.crt": not found`
	assertProxyTrustError := func(wantError string, wantOrigin ...string) {
		t.Helper()
		testutil.Eventually(t, func() bool {
			failures := compiled.Failures()
			return len(failures) == 1 && strings.Contains(failures["GatewayProxyTrust/demo/custom"], wantError) &&
				bundlesMatch(wantOrigin...)
		}, "proxy trust failure to keep both gateways published with the expected CA bundles")
	}
	assertProxyTrustError(invalidProxyKey, certs["public"], certs["old"], certs["new"])
	proxyRef.Key = "ca.crt"
	publish("missing-proxy-source")
	assertProxyTrustError(missingProxySource, certs["public"], certs["old"], certs["new"])

	proxyCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: inputs.RootNamespace, Name: "proxy-ca"},
		Data:       map[string]string{"ca.crt": certs["proxy"]},
	}
	configMaps.ConditionalUpdateObject(proxyCM)
	proxyCAs = []string{certs["public"], certs["proxy"]}
	assertBundle(certs["public"], certs["old"], certs["new"])

	rotatedProxyCM := proxyCM.DeepCopy()
	rotatedProxyCM.Data["ca.crt"] = certs["proxy-rotated"]
	configMaps.ConditionalUpdateObject(rotatedProxyCM)
	proxyCAs = []string{certs["public"], certs["proxy-rotated"]}
	assertBundle(certs["public"], certs["old"], certs["new"])

	proxyRef.Key = ""
	customGateway.UpstreamTrustBundle.AdditionalSources = sources[1:]
	publish("invalid-proxy-reference-and-origin-ca-update")
	assertProxyTrustError(invalidProxyKey, certs["public"], certs["new"])
	proxyRef.Key = "ca.crt"
	customGateway.UpstreamTrustBundle.AdditionalSources = sources
	publish("fixed-proxy-reference")
	assertBundle(certs["public"], certs["old"], certs["new"])

	upstreamRef := sources[0].GetConfigMapRef()
	proxyTrust := customGateway.GetProxyTrustBundle()
	upstreamRef.Key = ""
	customGateway.ProxyTrustBundle = nil
	proxyCAs = publicCAs
	publish("invalid-upstream-reference-and-proxy-ca-update")
	assertUpstreamTrustError(
		"upstreamTrustBundle.additionalSources[0].configMapRef.key must be a non-empty data key",
		certs["public"], certs["old"], certs["new"],
	)
	upstreamRef.Key = "ca.crt"
	customGateway.ProxyTrustBundle = proxyTrust
	proxyCAs = []string{certs["public"], certs["proxy-rotated"]}
	publish("fixed-upstream-reference")
	assertBundle(certs["public"], certs["old"], certs["new"])

	configMaps.DeleteObject(proxyCM.Namespace + "/" + proxyCM.Name)
	assertProxyTrustError(missingProxySource, certs["public"], certs["old"], certs["new"])
	customGateway.ProxyTrustBundle = nil
	publish("public-proxy-trust")
	proxyCAs = publicCAs
	assertBundle(certs["public"], certs["old"], certs["new"])

	for _, tc := range []struct {
		value  string
		reason string
	}{
		{"", "is empty"},
		{"invalid PEM", "non-certificate data"},
		{certs["old"] + leaf, "non-CA certificate"},
		{privateKey, "non-certificate data"},
	} {
		updated := cm.DeepCopy()
		updated.Data["ca.crt"] = tc.value
		configMaps.ConditionalUpdateObject(updated)
		testutil.Eventually(t, func() bool {
			return strings.Contains(compiled.Failures()["GatewayUpstreamTrust/demo/custom"], tc.reason)
		}, "specific invalid PEM update to be rejected")
		assertUpstreamTrustError(
			`ConfigMap agentio-system/company-ca key "ca.crt"`,
			certs["public"],
			certs["old"],
			certs["new"],
		)
	}
	configMaps.DeleteObject(cm.Namespace + "/" + cm.Name)
	assertUpstreamTrustError("not found", certs["public"], certs["old"], certs["new"])
	missingKey := cm.DeepCopy()
	missingKey.Data = nil
	configMaps.ConditionalUpdateObject(missingKey)
	assertUpstreamTrustError("data key not found", certs["public"], certs["old"], certs["new"])
	configMaps.ConditionalUpdateObject(cm)
	assertBundle(certs["public"], certs["old"], certs["new"])

	// Removing one source does not revoke a CA that another source still contains.
	rotating := secret.DeepCopy()
	rotating.Data["ca.crt"] = []byte(certs["old"] + certs["new"])
	secrets.ConditionalUpdateObject(rotating)
	customGateway.UpstreamTrustBundle.AdditionalSources = sources[1:]
	publish("secret-only")
	assertBundle(certs["public"], certs["old"], certs["new"])
	secrets.ConditionalUpdateObject(secret)
	assertBundle(certs["public"], certs["new"])
	invalidSecret := secret.DeepCopy()
	invalidSecret.Data["ca.crt"] = []byte("invalid")
	secrets.ConditionalUpdateObject(invalidSecret)
	assertUpstreamTrustError(`Secret agentio-system/partner-ca key "ca.crt"`, certs["public"], certs["new"])
	secrets.DeleteObject(secret.Namespace + "/" + secret.Name)
	assertUpstreamTrustError("not found", certs["public"], certs["new"])
	customGateway.UpstreamTrustBundle.AdditionalSources = nil
	publish("public-only")
	assertBundle(certs["public"])
}

func gatewayHasTrust(t *testing.T, compiled *Compiler, gateway string, wantProxy []string, wantOrigin ...string) bool {
	t.Helper()
	proxyCount, originCount := 0, 0
	for _, resource := range currentSnapshot(t, compiled).ListResourcesOwnedByGateway(model.ClusterType, gateway) {
		var want []string
		switch resource.XDSName {
		case networking.UpstreamProxyHTTPS:
			want = wantProxy
			proxyCount++
		case networking.TLSConnectOriginate,
			networking.WSSOriginate,
			networking.TLSProxyOriginate,
			networking.UpstreamProxyTunnel:
			want = wantOrigin
			originCount++
		default:
			continue
		}
		cluster := new(clusterv3.Cluster)
		if err := resource.Value.UnmarshalTo(cluster); err != nil {
			t.Fatal(err)
		}
		socket := cluster.GetTransportSocket()
		if resource.XDSName == networking.UpstreamProxyTunnel {
			tunnel := new(internalv3.InternalUpstreamTransport)
			if err := socket.GetTypedConfig().UnmarshalTo(tunnel); err != nil {
				t.Fatal(err)
			}
			socket = tunnel.GetTransportSocket()
		}
		ctx := new(tlsv3.UpstreamTlsContext)
		if err := socket.GetTypedConfig().UnmarshalTo(ctx); err != nil {
			t.Fatal(err)
		}
		ca := ctx.GetCommonTlsContext().GetValidationContext().GetTrustedCa()
		bundle := ca.GetInlineString()
		if ca.GetFilename() != "" || strings.Count(bundle, "-----BEGIN CERTIFICATE-----") != len(want) {
			return false
		}
		for _, cert := range want {
			if !strings.Contains(bundle, cert) {
				return false
			}
		}
	}
	// Two ordinary origination clusters, plus the proxy tunnel to the origin.
	return proxyCount == 1 && originCount == 4
}

func TestGatewayUpstreamTrustMissingSourceUsesPublicCA(t *testing.T) {
	publicCA, err := pki.NewSelfSignedCA("public", 365*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	privateCA, err := pki.NewSelfSignedCA("private", 365*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	stop := t.Context().Done()
	inputs := validCompilerInputs(stop)
	inputs.GatewayTrustBundle = string(publicCA.CertificatePEM())
	publicCAs := []string{inputs.GatewayTrustBundle}
	configMaps := krt.NewMutableCollection[*corev1.ConfigMap](nil, nil, krt.WithStop(stop))
	inputs.ConfigMaps = configMaps.AsCollection()
	config, err := agentioconfig.ApplyAgentioConfig(`
egressGateways:
  - name: egress
    namespace: demo
    upstreamTrustBundle:
      additionalSources:
        - configMapRef:
            name: origin-ca
            key: ca.crt
`, &configv1.AgentioConfig{})
	if err != nil {
		t.Fatal(err)
	}
	inputs.AgentioConfig = krt.NewStaticCollection(
		nil,
		[]model.AgentioConfiguration{{Value: config}},
		krt.WithStop(stop),
	)
	compiled, err := New(inputs, krt.NewOptionsBuilder(stop, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, func() bool {
		failures := compiled.Failures()
		return len(failures) == 1 && strings.Contains(failures["GatewayUpstreamTrust/demo/egress"], "not found") &&
			gatewayHasTrust(t, compiled, "demo/egress", publicCAs, publicCAs...)
	}, "the gateway to publish with public CA trust while the source is missing")

	privatePEM := string(privateCA.CertificatePEM())
	configMaps.ConditionalUpdateObject(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: inputs.RootNamespace, Name: "origin-ca"},
		Data:       map[string]string{"ca.crt": privatePEM},
	})
	testutil.Eventually(t, func() bool {
		return len(compiled.Failures()) == 0 &&
			gatewayHasTrust(t, compiled, "demo/egress", publicCAs, inputs.GatewayTrustBundle, privatePEM)
	}, "the gateway to publish both public and private origin CAs after the source appears")
}
