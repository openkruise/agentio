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
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	injectorv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/credential_injector/v3"
	genericv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/http/injected_credentials/generic/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/internal/testutil"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
	"github.com/openkruise/agentio/pkg/security/pki"
)

func TestAdditionalExtProcSecretTLS(t *testing.T) {
	const (
		rootNamespace       = "agentio-system"
		credentialNamespace = "processor-system"
		gateway             = "demo/egress"
		other               = "demo/other"
		host                = "processor.example.com"
		caName              = "processor-ca"
	)
	stop := krt.WithStop(t.Context().Done())
	secrets := krt.NewMutableCollection[*corev1.Secret](nil, nil, stop)
	configMaps := krt.NewMutableCollection[*corev1.ConfigMap](nil, nil, stop)
	fixture := newIncrementalFixture(t, func(inputs *Inputs) {
		inputs.Secrets = secrets.AsCollection()
		inputs.ConfigMaps = configMaps.AsCollection()
	})
	now := time.Now()
	ca, err := pki.NewSelfSignedCA("processor test CA", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	putClient := func(namespace, name string) {
		cert, err := ca.GenerateRSA(t.Context(), pki.LeafOptions{
			CurrentTime: now,
			CommonName:  name,
			Client:      true,
			Lifetime:    time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		secrets.ConditionalUpdateObject(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Data: map[string][]byte{
				corev1.TLSCertKey:       cert.CertificatePEM,
				corev1.TLSPrivateKeyKey: cert.PrivateKeyPEM,
			},
		})
	}
	putClient(credentialNamespace, "egress-client")
	putClient(rootNamespace, "egress-client")
	putClient(rootNamespace, "default-client")
	configMaps.ConditionalUpdateObject(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: rootNamespace, Name: caName},
		Data:       map[string]string{"ca.crt": string(ca.BundlePEM())},
	})
	settings := &configv1.ExtProcTLSSettings{
		Mode:       configv1.ExtProcTLSSettings_MUTUAL,
		ServerName: host,
		ClientCertificate: &configv1.ExtProcClientCertificate{
			SecretRef: &configv1.TargetReference{Name: "default-client"},
		},
		GatewayClientCertificateSecretRefs: map[string]*configv1.TargetReference{
			gateway: {Name: "egress-client", Namespace: credentialNamespace},
		},
		TrustBundle: &configv1.ExtProcTrustBundle{
			Source: &configv1.ExtProcTrustBundle_ConfigMapRef{
				ConfigMapRef: &configv1.TargetReference{Name: caName, Namespace: credentialNamespace},
			},
		},
	}
	provider := &configv1.ExtProcProvider{
		Name:       "policy",
		ServiceRef: &configv1.ServiceReference{Namespace: "demo", Name: "processor"},
		Tls:        settings,
	}
	config := &configv1.AgentioConfig{
		SandboxExtProc:     &configv1.ExtProcProvider{Service: "epe"},
		AdditionalExtProcs: []*configv1.ExtProcProvider{provider},
		EgressGateways: []*configv1.EgressGateway{
			{Namespace: "demo", Name: "egress"}, {Namespace: "demo", Name: "other"},
		},
	}
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{Value: config})
	waitSynced(t, fixture.compiler)

	clusterName := networking.AdditionalExtProcName(provider)
	clientName, rootsName := "ext-proc/"+clusterName+"/client", "ext-proc/"+clusterName+"/ca"
	clusterKey := gatewayResourceName(model.ClusterType, gateway, clusterName)
	endpointKey := gatewayResourceName(model.EndpointType, gateway, clusterName)
	get := fixture.compiler.graph.resources.GetKey
	cluster := func() *clusterv3.Cluster {
		resource := get(clusterKey)
		if resource == nil {
			return nil
		}
		value := new(clusterv3.Cluster)
		if err := resource.Value.UnmarshalTo(value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	secret := func(owner, name string) *model.Resource {
		return get(gatewayResourceName(model.SecretType, owner, name))
	}
	unavailable := func() bool {
		c := cluster()
		return c != nil && c.GetType() == clusterv3.Cluster_STATIC &&
			len(c.GetLoadAssignment().GetEndpoints()) == 0 &&
			get(endpointKey) == nil && secret(gateway, clientName) == nil && secret(gateway, rootsName) == nil
	}
	testutil.Eventually(t, unavailable, "an explicit namespace prevents fallback to a same-name root CA")
	configMaps.ConditionalUpdateObject(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: credentialNamespace, Name: caName},
		Data:       map[string]string{"ca.crt": string(ca.BundlePEM())},
	})
	available := func() bool {
		return cluster().GetType() == clusterv3.Cluster_EDS && get(endpointKey) != nil &&
			secret(gateway, clientName) != nil && secret(gateway, rootsName) != nil &&
			secret(other, clientName) != nil
	}
	testutil.Eventually(t, available, "valid references enable the processor")
	ctx := new(tlsv3.UpstreamTlsContext)
	if err := cluster().GetTransportSocket().GetTypedConfig().UnmarshalTo(ctx); err != nil {
		t.Fatal(err)
	}
	common := ctx.GetCommonTlsContext()
	identity := common.GetTlsCertificateSdsSecretConfigs()[0]
	validation := common.GetCombinedValidationContext()
	peer := validation.GetDefaultValidationContext().GetMatchTypedSubjectAltNames()[0]
	if ctx.GetSni() != host || peer.GetSanType() != tlsv3.SubjectAltNameMatcher_DNS ||
		peer.GetMatcher().GetExact() != host {
		t.Fatal("cluster does not verify the processor DNS identity")
	}
	if identity.GetName() != clientName || identity.GetSdsConfig().GetAds() == nil ||
		validation.GetValidationContextSdsSecretConfig().GetName() != rootsName ||
		len(common.GetTlsCertificates()) != 0 {
		t.Fatal("cluster does not use scoped ADS identities")
	}
	first, second := secret(gateway, clientName), secret(other, clientName)
	if first.Facts.GatewayOwner != gateway || second.Facts.GatewayOwner != other ||
		proto.Equal(first.Value, second.Value) {
		t.Fatal("gateways did not receive distinct identities in scoped resources")
	}
	putClient(credentialNamespace, "egress-client")
	testutil.Eventually(t, func() bool {
		current := secret(gateway, clientName)
		return current != nil && current.Hash != first.Hash && secret(other, clientName).Hash == second.Hash
	}, "renewing one gateway identity changes only its SDS secret")

	secrets.DeleteObject(credentialNamespace + "/egress-client")
	testutil.Eventually(t, unavailable, "a missing override prevents certificate fallback")
	if secret(other, clientName).Hash != second.Hash {
		t.Fatal("removing the override affected the other gateway")
	}
	putClient(credentialNamespace, "egress-client")
	testutil.Eventually(t, available, "restoring the Secret reconnects the processor")

	oldRoots := secret(gateway, rootsName).Hash
	rotatedCA, err := pki.NewSelfSignedCA("rotated processor test CA", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	secrets.ConditionalUpdateObject(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: credentialNamespace, Name: "secret-ca"},
		Data:       map[string][]byte{"ca.crt": rotatedCA.BundlePEM()},
	})
	next := proto.Clone(config).(*configv1.AgentioConfig)
	next.GetAdditionalExtProcs()[0].Tls.TrustBundle.Source = &configv1.ExtProcTrustBundle_SecretRef{
		SecretRef: &configv1.TargetReference{Name: "secret-ca", Namespace: credentialNamespace},
	}
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{Value: next})
	configMaps.DeleteObject(credentialNamespace + "/" + caName)
	testutil.Eventually(t, func() bool {
		roots := secret(gateway, rootsName)
		return roots != nil && roots.Hash != oldRoots && available()
	}, "switching the CA source updates the SDS validation context")
	simple := proto.Clone(next).(*configv1.AgentioConfig)
	tls := simple.GetAdditionalExtProcs()[0].Tls
	tls.Mode = configv1.ExtProcTLSSettings_SIMPLE
	tls.ClientCertificate = nil
	tls.GatewayClientCertificateSecretRefs = nil
	simple.AdditionalExtProcs[0].Authentication = &configv1.ExtProcAuthentication{
		BearerToken: &configv1.ExtProcBearerToken{
			SecretRef: &configv1.ExtProcSecretKeyRef{Name: "scanner-credentials", Key: "token"},
		},
	}
	putToken := func(value string) {
		secrets.ConditionalUpdateObject(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: rootNamespace, Name: "scanner-credentials"},
			Data:       map[string][]byte{"token": []byte(value)},
		})
	}
	putToken("scanner-v1")
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{Value: simple})
	tokenName := "ext-proc/" + clusterName + "/token"
	testutil.Eventually(t, func() bool {
		return secret(gateway, tokenName) != nil && secret(gateway, clientName) == nil &&
			cluster().GetType() == clusterv3.Cluster_EDS
	}, "SIMPLE replaces the client certificate with a bearer token")
	token := new(tlsv3.Secret)
	if err := secret(gateway, tokenName).Value.UnmarshalTo(token); err != nil {
		t.Fatal(err)
	}
	if string(token.GetGenericSecret().GetSecret().GetInlineBytes()) != "scanner-v1" {
		t.Fatal("expected token from the referenced Secret")
	}
	if err := cluster().GetTransportSocket().GetTypedConfig().UnmarshalTo(ctx); err != nil {
		t.Fatal(err)
	}
	common = ctx.GetCommonTlsContext()
	if ctx.GetSni() != host || len(common.GetTlsCertificateSdsSecretConfigs()) != 0 ||
		common.GetCombinedValidationContext().GetValidationContextSdsSecretConfig().GetName() != rootsName {
		t.Fatal("expected server-only TLS with the original trust bundle")
	}
	const protocol = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
	opts := new(httpv3.HttpProtocolOptions)
	if err := cluster().GetTypedExtensionProtocolOptions()[protocol].UnmarshalTo(opts); err != nil {
		t.Fatal(err)
	}
	filters := opts.GetHttpFilters()
	if len(filters) != 2 || filters[1].GetName() != "envoy.filters.http.upstream_codec" {
		t.Fatal("missing upstream filter chain")
	}
	injector := new(injectorv3.CredentialInjector)
	if err := filters[0].GetTypedConfig().UnmarshalTo(injector); err != nil {
		t.Fatal(err)
	}
	generic := new(genericv3.Generic)
	if err := injector.GetCredential().GetTypedConfig().UnmarshalTo(generic); err != nil {
		t.Fatal(err)
	}
	if !injector.GetOverwrite() || injector.GetAllowRequestWithoutCredential() ||
		generic.GetCredential().GetName() != tokenName || generic.GetHeaderValuePrefix() != "Bearer " {
		t.Fatal("expected mandatory Bearer injection from the provider's SDS reference")
	}
	before := get(clusterKey).Hash
	putToken("scanner-v2")
	testutil.Eventually(t, func() bool {
		current := secret(gateway, tokenName)
		return current != nil && current.Value.UnmarshalTo(token) == nil &&
			string(token.GetGenericSecret().GetSecret().GetInlineBytes()) == "scanner-v2"
	}, "updating the token changes its SDS value")
	if get(clusterKey).Hash != before {
		t.Fatal("rotating the token changed the processor cluster")
	}
	putToken("invalid\nvalue")
	testutil.Eventually(t, unavailable, "invalid token withdraws endpoints")
	putToken("scanner-v3")
	testutil.Eventually(t, func() bool {
		return secret(gateway, tokenName) != nil && get(endpointKey) != nil
	}, "repairing the token restores the processor")
	secrets.DeleteObject(rootNamespace + "/scanner-credentials")
	testutil.Eventually(t, func() bool {
		return unavailable() && secret(gateway, tokenName) == nil
	}, "deleting the token removes stale credentials and endpoints")
	putToken("scanner-v4")
	testutil.Eventually(t, func() bool {
		return secret(gateway, tokenName) != nil && get(endpointKey) != nil
	}, "recreating the token restores the processor")
	secrets.DeleteObject(credentialNamespace + "/secret-ca")
	testutil.Eventually(t, unavailable, "removing a CA Secret withdraws credentials and endpoints")
	if secret(gateway, tokenName) != nil {
		t.Fatal("token reference remained after CA removal")
	}
	plaintext := proto.Clone(simple).(*configv1.AgentioConfig)
	plaintext.AdditionalExtProcs[0].Tls = nil
	fixture.agentioConfig.ConditionalUpdateObject(model.AgentioConfiguration{Value: plaintext})
	testutil.Eventually(t, func() bool {
		return secret(gateway, tokenName) != nil && get(endpointKey) != nil
	}, "plaintext ext_proc needs only the token Secret")
	if cluster().GetTransportSocket() != nil || secret(gateway, rootsName) != nil {
		t.Fatal("plaintext processor retained TLS configuration")
	}
	if err := cluster().GetTypedExtensionProtocolOptions()[protocol].UnmarshalTo(opts); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(opts.GetHttpFilters()[0], filters[0]) {
		t.Fatal("disabling TLS changed bearer token injection")
	}
}
