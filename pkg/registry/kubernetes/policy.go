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

package kubernetes

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	"github.com/openkruise/agentio/pkg/model"
)

const (
	baseConfigMapName    = "agentio-config"
	primaryConfigMapName = "agentio-config-primary"
)

// AgentioConfigMapOptions identifies the ordered Kubernetes sources for
// Agentio configuration. PrimaryName may be empty to disable the overlay.
type AgentioConfigMapOptions struct {
	BaseName    string
	PrimaryName string
}

func defaultAgentioConfigMapOptions() AgentioConfigMapOptions {
	return AgentioConfigMapOptions{
		BaseName:    baseConfigMapName,
		PrimaryName: primaryConfigMapName,
	}
}

func defaultAgentioConfiguration() *configv1.AgentioConfig {
	return &configv1.AgentioConfig{
		SandboxIgnoredLabels: []string{
			"agentio.kruise.io/dataplane-mode",
			"pod-template-hash",
			"pod-template-generation",
			"controller-revision-hash",
		},
	}
}

func validateProtectedBackends(backends []*configv1.ProtectedBackend) error {
	seen := make(map[string]bool, len(backends))
	for i, backend := range backends {
		if backend.GetKind() != "Service" {
			return fmt.Errorf("protectedBackends[%d].kind: expected Service, got %q", i, backend.GetKind())
		}
		if errs := validation.IsDNS1123Label(backend.Namespace); len(errs) > 0 {
			return fmt.Errorf("protectedBackends[%d].namespace: %s", i, strings.Join(errs, "; "))
		}
		if errs := validation.IsDNS1123Label(backend.Name); len(errs) > 0 {
			return fmt.Errorf("protectedBackends[%d].name: %s", i, strings.Join(errs, "; "))
		}
		key := backend.Namespace + "/" + backend.Name
		if seen[key] {
			return fmt.Errorf("protectedBackends[%d]: duplicate Service %s", i, key)
		}
		seen[key] = true
	}
	return nil
}

func validateAgentioConfig(value *configv1.AgentioConfig) error {
	if err := value.GetEgressAuthorization().Validate(); err != nil {
		return err
	}
	if err := validateProtectedBackends(value.GetProtectedBackends()); err != nil {
		return err
	}
	for i, id := range value.GetTrustedEpeIdentities() {
		uri, err := model.ParseSPIFFEID(id)
		if err != nil {
			return fmt.Errorf("trustedEPEIdentities[%d]: %w", i, err)
		}
		if _, err := model.ParsePrincipal(id, uri.Host); err != nil {
			return fmt.Errorf("trustedEPEIdentities[%d]: %w", i, err)
		}
	}
	if err := model.ValidateAdditionalExtProcs(value.GetAdditionalExtProcs()); err != nil {
		return err
	}
	if err := model.ValidateExtProcServiceRef(value.GetSandboxExtProc()); err != nil {
		return fmt.Errorf("sandboxExtProc: %w", err)
	}
	if err := model.ValidateExtProcTLS(value.GetSandboxExtProc().GetTls()); err != nil {
		return err
	}
	if err := normalizeEgressServiceEntries(value.GetEgressGateways()); err != nil {
		return err
	}
	for i, gateway := range value.GetEgressGateways() {
		if err := model.ValidateDnsCacheSettings(gateway.GetDnsCache()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
		if err := model.ValidateExtProcServiceRef(gateway.GetExtProc()); err != nil {
			return fmt.Errorf("egressGateways[%d].extProc: %w", i, err)
		}
		if err := model.ValidateExtProcTLS(gateway.GetExtProc().GetTls()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
		if err := model.ValidateUpstreamTLS(gateway.GetTls().GetOrigination()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
		if err := model.ValidateAccessLogFormat(gateway.GetAccessLogFormat()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
		if err := model.ValidateBandwidthLimit(gateway.GetBandwidthLimit()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
		if err := model.ValidateConnectRateLimit(gateway.GetConnectRateLimit()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
		if err := model.ValidateConnectConcurrencyLimit(gateway.GetConnectConcurrencyLimit()); err != nil {
			return fmt.Errorf("egressGateways[%d].%w", i, err)
		}
	}
	return nil
}
