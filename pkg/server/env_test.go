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

package server

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"istio.io/istio/pkg/util/sets"

	"github.com/openkruise/agentio/pkg/features"
)

func TestDefaultOptionsContainsOnlyProcessWiring(t *testing.T) {
	options := DefaultOptions()
	if err := options.Validate(); err != nil {
		t.Fatalf("defaults are not valid process wiring: %v", err)
	}
	if options.DiscoveryAddress != ":15012" || options.MonitoringAddress != ":15014" {
		t.Fatalf("unexpected listener defaults: discovery=%q monitoring=%q",
			options.DiscoveryAddress, options.MonitoringAddress)
	}
	if options.ClusterID != "Kubernetes" || options.RootNamespace != "agentio-system" ||
		options.ClusterDomain != "cluster.local" || options.TrustDomain != "cluster.local" {
		t.Fatalf("unexpected identity defaults: %+v", options)
	}
}

func TestRemovedSandboxRuntimesRejectedBeforeKubernetes(t *testing.T) {
	for _, value := range []string{"", "kruise"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("AGENTIO_SANDBOX_RUNTIMES", value)
			options := DefaultOptions()
			options.Kubeconfig = "/does/not/exist"
			if err := Run(t.Context(), options); err == nil ||
				!strings.Contains(err.Error(), "AGENTIO_SANDBOX_RUNTIMES is no longer supported") {
				t.Fatalf("Run() error = %v, want migration error before loading Kubernetes config", err)
			}
		})
	}
}

func TestPilotCAConfigMapVariableIsIgnored(t *testing.T) {
	if os.Getenv("AGENTIO_ENV_ALIAS_HELPER") == "true" {
		if features.CAConfigMapName != "agentio-ca-certs" ||
			features.TrustBundleConfigMapName != "agentio-ca-root-cert" {
			t.Fatalf("CA ConfigMaps = root %q distributed %q, want Agentio defaults",
				features.CAConfigMapName, features.TrustBundleConfigMapName)
		}
		return
	}

	command := exec.Command(os.Args[0], "-test.run=^TestPilotCAConfigMapVariableIsIgnored$")
	command.Env = append(environmentWithout(
		os.Environ(),
		"PILOT_CA_CERT_CONFIGMAP",
		"AGENTIO_CA_CONFIGMAP_NAME",
		"AGENTIO_TRUST_BUNDLE_CONFIGMAP_NAME",
		"AGENTIO_ENV_ALIAS_HELPER",
	),
		"PILOT_CA_CERT_CONFIGMAP=agentio-chart-ca",
		"AGENTIO_ENV_ALIAS_HELPER=true",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, output)
	}
}

func TestPilotRequestRateLimitVariableIsIgnored(t *testing.T) {
	if os.Getenv("AGENTIO_REQUEST_RATE_HELPER") == "true" {
		if features.RequestRateLimit != 125 {
			t.Fatalf("request rate limit = %v, want CPU-budget default 125", features.RequestRateLimit)
		}
		return
	}

	command := exec.Command(os.Args[0], "-test.run=^TestPilotRequestRateLimitVariableIsIgnored$")
	command.Env = append(environmentWithout(
		os.Environ(),
		"AGENTIO_MAX_REQUESTS_PER_SECOND",
		"AGENTIO_XDS_CPU_BUDGET",
		"AGENTIO_PUSH_CONCURRENCY",
		"PILOT_MAX_REQUESTS_PER_SECOND",
		"AGENTIO_REQUEST_RATE_HELPER",
	),
		"PILOT_MAX_REQUESTS_PER_SECOND=11",
		"AGENTIO_XDS_CPU_BUDGET=500m",
		"AGENTIO_REQUEST_RATE_HELPER=true",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, output)
	}
}

func TestAgentioRequestRateLimitIsApplied(t *testing.T) {
	if os.Getenv("AGENTIO_REQUEST_RATE_VALUE_HELPER") == "true" {
		if features.RequestRateLimit != 23 {
			t.Fatalf("request rate limit = %v, want 23", features.RequestRateLimit)
		}
		return
	}

	command := exec.Command(os.Args[0], "-test.run=^TestAgentioRequestRateLimitIsApplied$")
	command.Env = append(environmentWithout(
		os.Environ(),
		"AGENTIO_MAX_REQUESTS_PER_SECOND",
		"PILOT_MAX_REQUESTS_PER_SECOND",
		"AGENTIO_REQUEST_RATE_VALUE_HELPER",
	),
		"AGENTIO_MAX_REQUESTS_PER_SECOND=23",
		"AGENTIO_REQUEST_RATE_VALUE_HELPER=true",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, output)
	}
}

func TestAgentioMaxServerConnectionAgeIsApplied(t *testing.T) {
	if os.Getenv("AGENTIO_CONNECTION_AGE_VALUE_HELPER") == "true" {
		if features.MaxServerConnectionAge != 47*time.Second {
			t.Fatalf("max server connection age = %v, want 47s", features.MaxServerConnectionAge)
		}
		return
	}

	command := exec.Command(os.Args[0], "-test.run=^TestAgentioMaxServerConnectionAgeIsApplied$")
	command.Env = append(environmentWithout(
		os.Environ(),
		"AGENTIO_KEEPALIVE_MAX_SERVER_CONNECTION_AGE",
		"AGENTIO_CONNECTION_AGE_VALUE_HELPER",
	),
		"AGENTIO_KEEPALIVE_MAX_SERVER_CONNECTION_AGE=47s",
		"AGENTIO_CONNECTION_AGE_VALUE_HELPER=true",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, output)
	}
}

func TestAgentioMaxServerConnectionAgeRejectsInvalidDuration(t *testing.T) {
	if os.Getenv("AGENTIO_CONNECTION_AGE_INVALID_HELPER") == "true" {
		if err := features.Validate(); err == nil || !strings.Contains(err.Error(), "max server connection age") {
			t.Fatalf("Validate() error = %v, want max server connection age error", err)
		}
		return
	}

	command := exec.Command(os.Args[0], "-test.run=^TestAgentioMaxServerConnectionAgeRejectsInvalidDuration$")
	command.Env = append(environmentWithout(
		os.Environ(),
		"AGENTIO_KEEPALIVE_MAX_SERVER_CONNECTION_AGE",
		"AGENTIO_CONNECTION_AGE_INVALID_HELPER",
	),
		"AGENTIO_KEEPALIVE_MAX_SERVER_CONNECTION_AGE=not-a-duration",
		"AGENTIO_CONNECTION_AGE_INVALID_HELPER=true",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, output)
	}
}

func environmentWithout(environment []string, names ...string) []string {
	excluded := sets.NewWithLength[string](len(names))
	for _, name := range names {
		excluded.Insert(name)
	}
	result := make([]string, 0, len(environment))
	for _, variable := range environment {
		name, _, _ := strings.Cut(variable, "=")
		if !excluded.Contains(name) {
			result = append(result, variable)
		}
	}
	return result
}

func TestAgentioJWKSCacheTTLEnvironment(t *testing.T) {
	const variable = "AGENTIO_KUBERNETES_JWKS_CACHE_TTL"
	const helper = "AGENTIO_JWKS_CACHE_TTL_TEST_EXPECTED"
	if expected := os.Getenv(helper); expected != "" {
		err := features.Validate()
		if expected == "invalid" {
			if err == nil || !strings.Contains(err.Error(), variable) {
				t.Fatalf("Validate() = %v, want %s error", err, variable)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := features.KubernetesJWKSCacheTTL.String(); got != expected {
			t.Fatalf("JWKS cache TTL = %s, want %s", got, expected)
		}
		return
	}
	for _, tc := range []struct {
		name     string
		value    string
		expected string
	}{
		{"default", "", "5m0s"},
		{"override", "1h", "1h0m0s"},
		{"short", "30s", "30s"},
		{"minimum", "5s", "5s"},
		{"empty", "", "invalid"},
		{"malformed", "not-a-duration", "invalid"},
		{"zero", "0s", "invalid"},
		{"negative", "-1m", "invalid"},
		{"below refresh interval", "1s", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := exec.Command(os.Args[0], "-test.run=^TestAgentioJWKSCacheTTLEnvironment$")
			command.Env = append(environmentWithout(os.Environ(), variable, helper), helper+"="+tc.expected)
			if tc.name != "default" {
				command.Env = append(command.Env, variable+"="+tc.value)
			}
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("environment test: %v\n%s", err, output)
			}
		})
	}
}

func TestPrintEnvironmentListsRegisteredVariables(t *testing.T) {
	var out strings.Builder
	if err := PrintEnvironment(&out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	for _, variable := range []string{
		"AGENTIO_SANDBOX_MODE",
		"AGENTIO_TOKEN_AUDIENCE",
		"AGENTIO_DNS_ZERO_TTL",
		"AGENTIO_DNS_MIN_TTL",
		"AGENTIO_DNS_STALE_TTL",
		"AGENTIO_ENABLE_POLICY_STATUS",
		"AGENTIO_KUBERNETES_WORKLOAD_AUTH_MODE",
		"AGENTIO_KUBERNETES_JWKS_CACHE_TTL",
		"AGENTIO_SCOPED_SECRETS",
		"AGENTIO_CONFIGMAP_NAME",
		"AGENTIO_ENABLE_DEBUG_ON_HTTP",
		"AGENTIO_PRIMARY_CONFIGMAP_NAME",
		"AGENTIO_CA_SECRET_NAME",
		"AGENTIO_MITM_CA_SECRET_NAMESPACE",
		"AGENTIO_GATEWAY_CONNECT_TIMEOUT",
		"AGENTIO_GATEWAY_INSPECTION_TIMEOUT",
		"AGENTIO_GATEWAY_PROXY_TCP_USER_TIMEOUT",
		"AGENTIO_ENABLE_GATEWAY_API",
		"AGENTIO_ENABLE_GATEWAY_DEPLOYER",
		"AGENTIO_ENABLE_SIDECAR_INJECTOR",
		"AGENTIO_ENABLE_CLIENT_TRUST_DISTRIBUTOR",
		"AGENTIO_MAX_REQUESTS_PER_SECOND",
		"AGENTIO_KEEPALIVE_MAX_SERVER_CONNECTION_AGE",
		"AGENTIO_ENABLE_SNI_TRAFFIC_POLICY",
		"AGENTIO_MESH_INTERNAL_TRAFFIC_POLICY",
	} {
		if !strings.Contains(body, variable) {
			t.Errorf("missing %s in the environment dump", variable)
		}
	}
	if !strings.Contains(body, "agentiod-ca-leader") {
		t.Fatalf("defaults are not shown:\n%s", body)
	}
	if strings.Contains(body, "Requires PILOT_ENABLE_AMBIENT") {
		t.Fatalf("environment help contains a removed Pilot dependency:\n%s", body)
	}
	for _, removed := range []string{
		"AGENTIO_ENABLE_GATEWAY_NETWORK_LIMITS",
		"AGENTIO_KRT_DEBOUNCE",
		"AGENTIO_KRT_DEBOUNCE_MAX",
		"AGENTIO_SANDBOX_RUNTIMES",
		"CA_TRUSTED_NODE_ACCOUNTS",
		"ENABLE_DEBUG_ON_HTTP",
		"ENABLE_SNI_TRAFFIC_POLICY",
		"INJECTION_WEBHOOK_CONFIG_NAME",
		"KRT_EVENT_DISTRIBUTE_DEBOUNCE",
		"MESH_INTERNAL_TRAFFIC_POLICY",
		"PRIMARY_AGENTIO_CONFIGMAP_NAME",
		"REVISION",
		"AGENTIO_GATEWAY_DEPLOYER",
		"AGENTIO_GATEWAY_VALUES_FILE",
		"AGENTIO_SIDECAR_INJECTOR",
		"AGENTIO_MESH_CONFIGMAP_NAME",
	} {
		if strings.Contains(body, "\n"+removed+" ") {
			t.Errorf("removed variable %s is still present in the environment dump", removed)
		}
	}
}

func TestSecretNamespaceScopeFeatureFlag(t *testing.T) {
	const variable = "AGENTIO_SCOPED_SECRETS"
	const helper = "AGENTIO_SECRET_SCOPE_TEST_HELPER"
	if expected := os.Getenv(helper); expected != "" {
		if features.ScopedSecrets != (expected == "true") {
			t.Fatalf("ScopedSecrets = %v, want %s", features.ScopedSecrets, expected)
		}
		return
	}
	for _, value := range []string{"", "true", "false"} {
		command := exec.Command(os.Args[0], "-test.run=^TestSecretNamespaceScopeFeatureFlag$")
		command.Env = environmentWithout(os.Environ(), variable, helper)
		expected := "true"
		if value != "" {
			command.Env = append(command.Env, variable+"="+value)
			expected = value
		}
		command.Env = append(command.Env, helper+"="+expected)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("flag %q failed: %v\n%s", value, err, output)
		}
	}
}

func TestPolicyStatusFeatureFlag(t *testing.T) {
	const variable = "AGENTIO_ENABLE_POLICY_STATUS"
	const helper = "AGENTIO_POLICY_STATUS_TEST_HELPER"
	if expected := os.Getenv(helper); expected != "" {
		if features.EnablePolicyStatus != (expected == "true") {
			t.Fatalf("EnablePolicyStatus = %v, want %s", features.EnablePolicyStatus, expected)
		}
		return
	}
	for _, value := range []string{"", "true", "false"} {
		command := exec.Command(os.Args[0], "-test.run=^TestPolicyStatusFeatureFlag$")
		command.Env = environmentWithout(os.Environ(), variable, helper)
		expected := "true"
		if value != "" {
			command.Env = append(command.Env, variable+"="+value)
			expected = value
		}
		command.Env = append(command.Env, helper+"="+expected)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("flag %q failed: %v\n%s", value, err, output)
		}
	}
}

func TestPolicyDNSEnvironment(t *testing.T) {
	const helper = "AGENTIO_TEST_DNS_EXPECT"
	if want := os.Getenv(helper); want != "" {
		err := features.Validate()
		if strings.HasPrefix(want, "AGENTIO_") {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Validate() = %v, want error for %s", err, want)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(
			[]string{features.DNSZeroTTL.String(), features.DNSMinTTL.String(), features.DNSStaleTTL.String()},
			"/",
		)
		if got != want {
			t.Fatalf("DNS settings = %s, want %s", got, want)
		}
		return
	}
	for _, tc := range []struct {
		name string
		want string
		env  []string
	}{
		{"defaults", "30s/30s/10s", nil},
		{"strict", "0s/0s/0s", []string{"AGENTIO_DNS_ZERO_TTL=0s", "AGENTIO_DNS_MIN_TTL=0s", "AGENTIO_DNS_STALE_TTL=0s"}},
		{"override", "10s/5s/1m0s", []string{"AGENTIO_DNS_ZERO_TTL=10s", "AGENTIO_DNS_MIN_TTL=5s", "AGENTIO_DNS_STALE_TTL=60s"}},
		{"too fast", "AGENTIO_DNS_ZERO_TTL", []string{"AGENTIO_DNS_ZERO_TTL=1ms"}},
		{"malformed", "AGENTIO_DNS_MIN_TTL", []string{"AGENTIO_DNS_MIN_TTL=bad"}},
		{"negative", "AGENTIO_DNS_STALE_TTL", []string{"AGENTIO_DNS_STALE_TTL=-1s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := exec.Command(os.Args[0], "-test.run=^TestPolicyDNSEnvironment$")
			command.Env = environmentWithout(
				os.Environ(),
				helper,
				"AGENTIO_DNS_ZERO_TTL",
				"AGENTIO_DNS_MIN_TTL",
				"AGENTIO_DNS_STALE_TTL",
			)
			command.Env = append(command.Env, tc.env...)
			command.Env = append(command.Env, helper+"="+tc.want)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("environment test: %v\n%s", err, output)
			}
		})
	}
}
