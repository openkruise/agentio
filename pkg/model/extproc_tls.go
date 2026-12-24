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

package model

import (
	"fmt"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	configv1 "github.com/openkruise/agentio/api/config/v1"
)

// ExtProcUsesCertificateRefs selects Kubernetes credentials for the processor.
func ExtProcUsesCertificateRefs(settings *configv1.ExtProcTLSSettings) bool {
	return settings.GetClientCertificate() != nil || settings.GetTrustBundle() != nil ||
		len(settings.GetGatewayClientCertificateSecretRefs()) > 0
}

// ExtProcUsesSecrets reports whether the processor needs resources from Agentiod's SDS.
func ExtProcUsesSecrets(provider *configv1.ExtProcProvider) bool {
	return provider.GetAuthentication() != nil || ExtProcUsesCertificateRefs(provider.GetTls())
}

// ExtProcServerName is shared by gRPC authority, SNI and certificate verification.
func ExtProcServerName(provider *configv1.ExtProcProvider) string {
	tls := provider.GetTls()
	if tls.GetMode() == configv1.ExtProcTLSSettings_SIMPLE && provider.GetServiceRef() == nil &&
		tls.GetServerName() == "" && len(tls.GetServerSpiffeIds()) == 0 {
		return provider.GetService()
	}
	return tls.GetServerName()
}

// ValidateExtProcSecurity validates the authentication and its transport together.
func ValidateExtProcSecurity(provider *configv1.ExtProcProvider) error {
	settings := provider.GetTls()
	if auth := provider.GetAuthentication(); auth != nil {
		ref := auth.GetBearerToken().GetSecretRef()
		if len(validation.IsDNS1123Subdomain(ref.GetName())) != 0 || len(validation.IsConfigMapKey(ref.GetKey())) != 0 {
			return fmt.Errorf("extProc.authentication.bearerToken.secretRef requires a valid Secret name and key")
		}
	}
	return validateExtProcTLS(settings, ExtProcServerName(provider))
}

// ValidateExtProcTLS checks the processor's transport and exact peer identities.
func ValidateExtProcTLS(settings *configv1.ExtProcTLSSettings) error {
	return validateExtProcTLS(settings, settings.GetServerName())
}

func validateExtProcTLS(settings *configv1.ExtProcTLSSettings, serverName string) error {
	references := ExtProcUsesCertificateRefs(settings)
	serverIdentity := settings.GetServerName() != "" || len(settings.GetServerSpiffeIds()) > 0
	peerIDs := settings.GetPeerSpiffeIds()
	switch settings.GetMode() {
	case configv1.ExtProcTLSSettings_DISABLE:
		if references || serverIdentity || len(peerIDs) > 0 {
			return fmt.Errorf("extProc.tls certificate references and peer identities require SIMPLE or MUTUAL mode")
		}
	case configv1.ExtProcTLSSettings_SIMPLE:
		if settings.GetClientCertificate() != nil || len(settings.GetGatewayClientCertificateSecretRefs()) != 0 {
			return fmt.Errorf("extProc.tls SIMPLE mode does not accept client certificates")
		}
		return validateExtProcCertificateRefs(settings, serverName)
	case configv1.ExtProcTLSSettings_MUTUAL:
		if references {
			return validateExtProcCertificateRefs(settings, serverName)
		}
		if serverIdentity {
			return fmt.Errorf("extProc.tls.serverName and serverSpiffeIDs require Kubernetes certificate references")
		}
		if len(peerIDs) == 0 {
			return fmt.Errorf("extProc.tls.peerSpiffeIDs must not be empty in MUTUAL mode")
		}
	default:
		return fmt.Errorf("extProc.tls.mode must be DISABLE, SIMPLE or MUTUAL")
	}
	return validateExtProcSpiffeIDs("peerSpiffeIDs", peerIDs)
}

func validateExtProcSpiffeIDs(field string, ids []string) error {
	for i, id := range ids {
		uri, err := ParseSPIFFEID(id)
		if err != nil {
			return fmt.Errorf("extProc.tls.%s[%d]: %w", field, i, err)
		}
		if uri.String() != id {
			return fmt.Errorf(
				"extProc.tls.%s[%d]: SPIFFE ID %q must use canonical form %q",
				field,
				i,
				id,
				uri.String(),
			)
		}
	}
	return nil
}

func validateExtProcCertificateRefs(settings *configv1.ExtProcTLSSettings, name string) error {
	if len(settings.GetPeerSpiffeIds()) != 0 {
		return fmt.Errorf("extProc.tls.peerSpiffeIDs is reserved for workload credentials")
	}
	if (name == "") == (len(settings.GetServerSpiffeIds()) == 0) {
		return fmt.Errorf("extProc.tls certificate references require exactly one of serverName or serverSpiffeIDs")
	}
	if name != "" {
		if problem := validateExactFQDN(name); problem != "" {
			return fmt.Errorf("extProc.tls.serverName: %s", problem)
		}
	}
	bundle := settings.GetTrustBundle()
	if settings.GetMode() == configv1.ExtProcTLSSettings_SIMPLE && bundle == nil && name != "" {
		return nil
	}
	switch {
	case bundle.GetConfigMapRef() != nil:
		if err := validateExtProcReference("trustBundle.configMapRef", bundle.GetConfigMapRef()); err != nil {
			return err
		}
	case bundle.GetSecretRef() != nil:
		if err := validateExtProcReference("trustBundle.secretRef", bundle.GetSecretRef()); err != nil {
			return err
		}
	default:
		return fmt.Errorf("extProc.tls requires trustBundle.configMapRef or trustBundle.secretRef")
	}
	if settings.GetMode() == configv1.ExtProcTLSSettings_MUTUAL {
		if err := validateExtProcClientCertificates(settings); err != nil {
			return err
		}
	}
	return validateExtProcSpiffeIDs("serverSpiffeIDs", settings.GetServerSpiffeIds())
}

func validateExtProcClientCertificates(settings *configv1.ExtProcTLSSettings) error {
	overrides := settings.GetGatewayClientCertificateSecretRefs()
	if client := settings.GetClientCertificate(); client != nil {
		if client.GetSecretRef() == nil {
			return fmt.Errorf("extProc.tls.clientCertificate.secretRef is required")
		}
		if err := validateExtProcReference("clientCertificate.secretRef", client.GetSecretRef()); err != nil {
			return err
		}
	} else if len(overrides) == 0 {
		return fmt.Errorf("extProc.tls requires clientCertificate.secretRef or gatewayClientCertificateSecretRefs")
	}
	names := make([]string, 0, len(overrides))
	for gateway := range overrides {
		names = append(names, gateway)
	}
	sort.Strings(names)
	for _, gateway := range names {
		ns, sa, found := strings.Cut(gateway, "/")
		if !found || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1123Subdomain(sa)) > 0 {
			return fmt.Errorf(
				"extProc.tls.gatewayClientCertificateSecretRefs[%q] must use a namespace/ServiceAccount key",
				gateway,
			)
		}
		field := fmt.Sprintf("gatewayClientCertificateSecretRefs[%q]", gateway)
		if err := validateExtProcReference(field, overrides[gateway]); err != nil {
			return err
		}
	}
	return nil
}

func validateExtProcReference(field string, ref *configv1.TargetReference) error {
	if errs := validation.IsDNS1123Subdomain(ref.GetName()); len(errs) > 0 {
		return fmt.Errorf("extProc.tls.%s.name: %s", field, strings.Join(errs, "; "))
	}
	if namespace := ref.GetNamespace(); namespace != "" {
		if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
			return fmt.Errorf("extProc.tls.%s.namespace: %s", field, strings.Join(errs, "; "))
		}
	}
	return nil
}
