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
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"regexp"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"google.golang.org/protobuf/types/known/anypb"
	corev1 "k8s.io/api/core/v1"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/clienttrust"
	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
)

func extProcTLSResources(
	ctx krt.HandlerContext, inputs Inputs, gateway string,
	primary *configv1.ExtProcProvider, additional []*configv1.ExtProcProvider,
) (map[string]networking.ExtProcTLSSecrets, []model.Resource, error) {
	if !model.ExtProcEnabled(primary) {
		return nil, nil, nil
	}
	refs := make(map[string]networking.ExtProcTLSSecrets)
	var resources []model.Resource
	var failures []error
	for i, provider := range append([]*configv1.ExtProcProvider{primary}, additional...) {
		if !model.ExtProcUsesSecrets(provider) {
			continue
		}
		name := networking.ExtProcCluster
		if i > 0 {
			name = networking.AdditionalExtProcName(provider)
		}
		secrets, err := loadExtProcSecrets(ctx, inputs, provider, gateway, name)
		if err != nil {
			failures = append(failures, fmt.Errorf("extProc cluster %s: %w", name, err))
			continue
		}
		var ref networking.ExtProcTLSSecrets
		for _, secret := range secrets {
			switch secret.GetType().(type) {
			case *tlsv3.Secret_TlsCertificate:
				ref.Certificate = secret.Name
			case *tlsv3.Secret_ValidationContext:
				ref.ValidationContext = secret.Name
			case *tlsv3.Secret_GenericSecret:
				ref.Token = secret.Name
			}
			value, err := anypb.New(secret)
			if err != nil {
				return nil, nil, fmt.Errorf("encode TLS secret %q: %w", secret.Name, err)
			}
			resource, err := model.NewResource(
				model.ResourceKey{TypeURL: model.SecretType, Name: gateway + "|" + secret.Name},
				secret.Name, model.Prebuilt(value), nil, model.ResourceFacts{GatewayOwner: gateway},
			)
			if err != nil {
				return nil, nil, err
			}
			resources = append(resources, resource)
		}
		refs[name] = ref
	}
	return refs, resources, errors.Join(failures...)
}

// RFC 6750 section 2.1. Never include the value in configuration errors.
var bearerTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

func loadExtProcSecrets(
	ctx krt.HandlerContext, inputs Inputs, provider *configv1.ExtProcProvider, gateway, cluster string,
) ([]*tlsv3.Secret, error) {
	prefix := "ext-proc/" + cluster + "/"
	var secrets []*tlsv3.Secret
	settings := provider.GetTls()
	if settings.GetClientCertificate() != nil || len(settings.GetGatewayClientCertificateSecretRefs()) != 0 {
		ref := settings.GetGatewayClientCertificateSecretRefs()[gateway]
		if ref == nil {
			ref = settings.GetClientCertificate().GetSecretRef()
		}
		if ref == nil {
			return nil, fmt.Errorf("no client certificate Secret configured for gateway %s", gateway)
		}
		clientName := extProcTLSReferenceKey(inputs.RootNamespace, ref)
		client := krt.FetchOne(ctx, inputs.Secrets, krt.FilterKey(clientName))
		if client == nil {
			return nil, fmt.Errorf("client certificate Secret %s not found", clientName)
		}
		certPEM, keyPEM := (*client).Data[corev1.TLSCertKey], (*client).Data[corev1.TLSPrivateKeyKey]
		if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
			return nil, fmt.Errorf("client certificate Secret %s has invalid tls.crt or tls.key: %w", clientName, err)
		}
		secrets = append(secrets, &tlsv3.Secret{
			Name: prefix + "client",
			Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
				CertificateChain: extProcPEM(certPEM),
				PrivateKey:       extProcPEM(keyPEM),
			}},
		})
	}
	if settings.GetTrustBundle() != nil {
		roots, err := loadExtProcCA(ctx, inputs, settings)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, &tlsv3.Secret{
			Name: prefix + "ca",
			Type: &tlsv3.Secret_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
				TrustedCa: extProcPEM(roots),
			}},
		})
	}
	if auth := provider.GetAuthentication(); auth != nil {
		ref := auth.GetBearerToken().GetSecretRef()
		name := inputs.RootNamespace + "/" + ref.GetName()
		object := krt.FetchOne(ctx, inputs.Secrets, krt.FilterKey(name))
		if object == nil {
			return nil, fmt.Errorf("bearer token Secret %s not found", name)
		}
		token := (*object).Data[ref.GetKey()]
		if !bearerTokenPattern.Match(token) {
			return nil, fmt.Errorf("bearer token Secret %s key %q is missing or invalid", name, ref.GetKey())
		}
		secrets = append(secrets, &tlsv3.Secret{
			Name: prefix + "token",
			Type: &tlsv3.Secret_GenericSecret{GenericSecret: &tlsv3.GenericSecret{
				Secret: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: token}},
			}},
		})
	}
	return secrets, nil
}

func loadExtProcCA(ctx krt.HandlerContext, inputs Inputs, settings *configv1.ExtProcTLSSettings) ([]byte, error) {
	var pem []byte
	var source string
	bundle := settings.GetTrustBundle()
	if ref := bundle.GetConfigMapRef(); ref != nil {
		name := extProcTLSReferenceKey(inputs.RootNamespace, ref)
		source = "ConfigMap " + name
		object := krt.FetchOne(ctx, inputs.ConfigMaps, krt.FilterKey(name))
		if object == nil {
			return nil, fmt.Errorf("CA %s not found", source)
		}
		pem = []byte((*object).Data["ca.crt"])
	} else {
		name := extProcTLSReferenceKey(inputs.RootNamespace, bundle.GetSecretRef())
		source = "Secret " + name
		object := krt.FetchOne(ctx, inputs.Secrets, krt.FilterKey(name))
		if object == nil {
			return nil, fmt.Errorf("CA %s not found", source)
		}
		pem = (*object).Data["ca.crt"]
	}
	validated, _, err := clienttrust.Merge([][]byte{pem}, time.Now())
	if err != nil {
		return nil, fmt.Errorf("CA %s has invalid ca.crt: %w", source, err)
	}
	return validated, nil
}

func extProcTLSReferenceKey(rootNamespace string, ref *configv1.TargetReference) string {
	return cmp.Or(ref.GetNamespace(), rootNamespace) + "/" + ref.GetName()
}

func extProcPEM(pem []byte) *corev3.DataSource {
	return &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: pem}}
}
