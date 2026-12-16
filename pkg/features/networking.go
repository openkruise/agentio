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

package features

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"istio.io/istio/pkg/env"

	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
)

// GatewayNetworkLimits stays off until bandwidth pacing can use native inspection timeouts.
const GatewayNetworkLimits = false

var (
	GatewayConnectTimeout = env.Register(
		"AGENTIO_GATEWAY_CONNECT_TIMEOUT",
		10*time.Second,
		"Connect timeout for passthrough, dynamic-forward-proxy, and request-level HTTPS proxy tunnels.",
	).Get()
	GatewayInspectionTimeout = env.Register(
		"AGENTIO_GATEWAY_INSPECTION_TIMEOUT",
		5*time.Second,
		"Protocol inspection timeout for each internal gateway listener, before and after TLS termination. Must be a positive whole number of milliseconds.",
	).Get()
	GatewayProxyTCPUserTimeout = env.Register(
		"AGENTIO_GATEWAY_PROXY_TCP_USER_TIMEOUT",
		60*time.Second,
		"Linux TCP user timeout for connections to HTTP and HTTPS forward proxies. Set to 0s to use the system default.",
	).Get()
	GatewayRootCAPath = env.Register(
		"AGENTIO_GATEWAY_ROOT_CA_PATH",
		"",
		"Legacy gateway-local CA bundle path. Unused by Agentiod, which distributes its public CA trust package through xDS.",
	).Get()
	EnableSNITrafficPolicy = env.Register(
		"AGENTIO_ENABLE_SNI_TRAFFIC_POLICY",
		false,
		"If enabled, enforce SNI traffic policies in egress gateways, using HBONE TLS action headers when present.",
	).Get()
	MeshInternalTrafficPolicy = meshInternalTrafficPolicyFromString(env.Register(
		"AGENTIO_MESH_INTERNAL_TRAFFIC_POLICY",
		"PEER_AWARE",
		"Controls how mesh-internal (east-west) traffic is handled for sandbox tunnel proxies. "+
			"Allowed values are PEER_AWARE and PASSTHROUGH.",
	).Get())
)

// ResolveGatewayRootCAPath returns the gateway root CA bundle path used for
// TLS origination. An explicitly configured AGENTIO_GATEWAY_ROOT_CA_PATH wins;
// otherwise the first existing well-known OS CA bundle is detected, mirroring
// release-0.1 istio GetOSRootFilePath. Returns "" when nothing is found.
func ResolveGatewayRootCAPath() string {
	if path := strings.TrimSpace(GatewayRootCAPath); path != "" {
		return path
	}
	return getOSRootCAFilePath()
}

// getOSRootCAFilePath returns the first existing file among the well-known
// Linux/BSD CA certificate locations. Source of paths:
// https://golang.org/src/crypto/x509/root_linux.go
func getOSRootCAFilePath() string {
	certFiles := []string{
		"/etc/ssl/certs/ca-certificates.crt",                // Debian/Ubuntu/Gentoo etc.
		"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora/RHEL 6
		"/etc/ssl/ca-bundle.pem",                            // OpenSUSE
		"/etc/pki/tls/cacert.pem",                           // OpenELEC
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS/RHEL 7
		"/etc/ssl/cert.pem",                                 // Alpine Linux
		"/usr/local/etc/ssl/cert.pem",                       // FreeBSD
		"/etc/ssl/certs/ca-certificates",                    // Talos Linux
	}
	for _, cert := range certFiles {
		if _, err := os.Stat(cert); err == nil {
			return cert
		}
	}
	return ""
}

func validateNetworking() error {
	if GatewayConnectTimeout <= 0 {
		return fmt.Errorf("gateway connect timeout must be positive")
	}
	// A zero-millisecond listener timeout disables Envoy's inspection deadline.
	if d := GatewayInspectionTimeout; d <= 0 || d%time.Millisecond != 0 {
		return fmt.Errorf("AGENTIO_GATEWAY_INSPECTION_TIMEOUT must be a positive whole number of milliseconds")
	}
	// Envoy passes TCP_USER_TIMEOUT to Linux as a signed integer in milliseconds.
	if d := GatewayProxyTCPUserTimeout; d < 0 || d > math.MaxInt32*time.Millisecond || d%time.Millisecond != 0 {
		return fmt.Errorf("AGENTIO_GATEWAY_PROXY_TCP_USER_TIMEOUT must be an integer from 0 to %d ms", math.MaxInt32)
	}
	if strings.TrimSpace(ClientTrustPackagePath) == "" {
		return fmt.Errorf("public CA trust package path is required (AGENTIO_CLIENT_TRUST_PACKAGE_PATH)")
	}
	return nil
}

func meshInternalTrafficPolicyFromString(value string) extensionsv1.MeshInternalTrafficPolicy {
	if number, found := extensionsv1.MeshInternalTrafficPolicy_value["MESH_INTERNAL_"+value]; found {
		return extensionsv1.MeshInternalTrafficPolicy(number)
	}
	return extensionsv1.MeshInternalTrafficPolicy_MESH_INTERNAL_PEER_AWARE
}
