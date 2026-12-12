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

	"github.com/openkruise/agentio/pkg/krt"
	"github.com/openkruise/agentio/pkg/model"
	podsource "github.com/openkruise/agentio/pkg/registry/kubernetes/pod"
)

// GatewayCertificateAuthorizer is the Kubernetes gateway certificate policy
// view: an authenticated egress gateway may obtain MITM certificates only for
// the gateway scope established by the registry when its connection was authenticated.
// Gateway declarations come from the conflict-free, source-merged collection.
type GatewayCertificateAuthorizer struct {
	gateways krt.Collection[model.Gateway]
}

// NewGatewayCertificateAuthorizer checks gateway scopes against the registered gateway collection.
func NewGatewayCertificateAuthorizer(
	gateways krt.Collection[model.Gateway],
) *GatewayCertificateAuthorizer {
	return &GatewayCertificateAuthorizer{gateways: gateways}
}

func (r *Registry) GatewayCertificateAuthorizer() *GatewayCertificateAuthorizer {
	return NewGatewayCertificateAuthorizer(r.Gateways)
}

func (a *GatewayCertificateAuthorizer) Authorize(scope model.ClientScope) error {
	if a == nil || a.gateways == nil {
		return fmt.Errorf("authorize gateway certificate: registry is not configured")
	}
	if err := scope.Validate(); err != nil {
		return err
	}
	if scope.Class != model.ClientAgentioEgress {
		return fmt.Errorf("authorize gateway certificate: an egress gateway scope is required")
	}
	namespace, serviceAccount, ok := podsource.ServiceAccountFromPrincipal(scope.Principal)
	if !ok || scope.GatewayKey != namespace+"/"+serviceAccount {
		return fmt.Errorf("authorize gateway certificate: ServiceAccount does not match gateway namespace/name")
	}
	gateway := a.gateways.GetKey(scope.GatewayKey)
	if gateway != nil && gateway.ValidateForUse() == nil {
		return nil
	}
	return fmt.Errorf(
		"authorize gateway certificate: gateway %s is not registered, valid, or conflict-free",
		scope.GatewayKey,
	)
}
