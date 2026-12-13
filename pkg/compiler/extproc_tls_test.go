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
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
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
	clusterKey := gatewayResourceName(model.ClusterType, gateway, "agentio-egress|"+clusterName)
	endpointKey := gatewayResourceName(model.EndpointType, gateway, "agentio-egress|"+clusterName)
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
	secrets.DeleteObject(credentialNamespace + "/secret-ca")
	testutil.Eventually(t, unavailable, "removing a CA Secret withdraws credentials and endpoints")
}
