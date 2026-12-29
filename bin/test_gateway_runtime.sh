#!/usr/bin/env bash
# Test gateway lifecycle, forwarding and extensions using community Envoy or an explicit gateway image.
set -euo pipefail
# Reuse the Dockerfile's pin so unit CI and the packaged runtime stay aligned.
image=${1:-}
build_metrics=false
if [[ -z "$image" ]]; then
  build_metrics=true
  image=$(sed -n "s/^ARG ENVOY_IMAGE=//p" docker/Dockerfile.gateway)
fi
: "${image:?missing Envoy image pin in docker/Dockerfile.gateway}"
artifacts=$(mktemp -d)
trap 'rm -rf "$artifacts"' EXIT
chmod 755 "$artifacts"
module_mount=()
agent_mount=()
if "$build_metrics"; then
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$artifacts/gateway-agent" ./cmd/gateway-agent
  chmod 755 "$artifacts/gateway-agent"
  agent_mount=(--mount "type=bind,src=$artifacts/gateway-agent,dst=/usr/local/bin/gateway-agent,readonly")
  docker build --platform linux/amd64 -f docker/Dockerfile.gateway --target gateway-test-artifacts \
    --output "type=local,dest=$artifacts" .
  chmod 755 "$artifacts" "$artifacts"/*.so
  module_mount=(
    --mount "type=bind,src=$artifacts/libagentio_gateway_metrics.so,dst=/usr/local/lib/libagentio_gateway_metrics.so,readonly"
    --mount "type=bind,src=$artifacts/libenvoy_agentio_connection_policy.so,dst=/usr/local/lib/libenvoy_agentio_connection_policy.so,readonly"
    --mount "type=bind,src=$artifacts/libenvoy_agentio_network_limits.so,dst=/usr/local/lib/libenvoy_agentio_network_limits.so,readonly"
    --mount "type=bind,src=$artifacts/libenvoy_agentio_body_processing.so,dst=/usr/local/lib/libenvoy_agentio_body_processing.so,readonly"
  )
fi
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o "$artifacts/gatewayagent.test" ./pkg/gatewayagent
chmod 755 "$artifacts/gatewayagent.test"
docker run --rm --platform linux/amd64 --user 1337:1337 \
  --entrypoint /tests/gatewayagent.test \
  --mount "type=bind,src=$artifacts/gatewayagent.test,dst=/tests/gatewayagent.test,readonly" \
  "${module_mount[@]}" "${agent_mount[@]}" \
  -e AGENTIO_TEST_AGENT_BINARY=/usr/local/bin/gateway-agent \
  -e AGENTIO_TEST_ENVOY_BINARY=/usr/local/bin/envoy \
  -e AGENTIO_TEST_NETWORK_FAULTS=1 \
  "$image" -test.v -test.timeout=90s \
  -test.run='TestGatewayAgentLifecycle|TestCommunityEnvoyWasmECDS|TestCommunityEnvoyBodyProcessingECDS|TestADSDetectsSilentBlackhole|TestEnvoyConfiguredBootstrap|TestCommunityEnvoyDynamicMetrics|TestCommunityEnvoyInternalConnect|TestCommunityEnvoyHTTPMetrics'

# Exercise endpoint/Host/SNI binding, EPE authorization, and post-TLS forwarding against real Envoy.
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o "$artifacts/networking.test" ./pkg/networking
chmod 755 "$artifacts/networking.test"
docker run --rm --platform linux/amd64 --user 1337:1337 \
  --entrypoint /tests/networking.test \
  --mount "type=bind,src=$artifacts/networking.test,dst=/tests/networking.test,readonly" \
  "${module_mount[@]}" \
  -e AGENTIO_TEST_ENVOY_BINARY=/usr/local/bin/envoy \
  -e AGENTIO_TEST_CONNECTION_POLICY_LIBRARY=/usr/local/lib/libenvoy_agentio_connection_policy.so \
  "$image" -test.v -test.timeout=90s \
  -test.run='^(TestEnvoyBufferedEPEForwarding|TestEnvoyDirectTCPDeny|TestEnvoyEndpointServiceEntry|TestEnvoyPostTLSForwarding|TestEnvoyStaticSNIOverlap|TestEnvoyTCPPassthroughServerFirst|TestEnvoyEgressAuthorizationUpdate|TestEnvoyEgressAuthorizationCONNECT)$'

# Exercise production MITM signing and Delta SDS against real Envoy, including
# an ADS outage that spans X.509 expiry. The large load run remains opt-in.
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o "$artifacts/sds.test" ./pkg/xds
chmod 755 "$artifacts/sds.test"
docker run --rm --platform linux/amd64 --user 1337:1337 \
  --entrypoint /tests/sds.test \
  --mount "type=bind,src=$artifacts/sds.test,dst=/tests/sds.test,readonly" \
  "${module_mount[@]}" \
  -e AGENTIO_TEST_ENVOY_BINARY=/usr/local/bin/envoy \
  -e AGENTIO_TEST_SDS_HARD_EXPIRY=1 \
  "$image" -test.v -test.timeout=3m \
  -test.run='^TestSDSEnvoyECDSACompatibility$'
