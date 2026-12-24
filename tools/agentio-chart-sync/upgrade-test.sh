#!/usr/bin/env bash
# Run only against a disposable kind cluster with its own kubeconfig.
set -euo pipefail
old=${1:?original sandbox-manager chart}
new=${2:?synchronized sandbox-manager chart}
version=${3:?Agentio release tag}
[[ $(kubectl config current-context) == kind-agentio-chart-upgrade ]]
args=(-n sandbox-system --set e2b.adminApiKey=test,ingress.className=test,agentio.enabled=true)

# The API server must accept the upgrade without replacing the Deployment.
helm install sandbox-manager "$old" "${args[@]}" --create-namespace --hide-notes
uid=$(kubectl -n sandbox-system get deploy agentio-egress -o jsonpath='{.metadata.uid}')
helm upgrade sandbox-manager "$new" "${args[@]}" --hide-notes
gateway=$(kubectl -n sandbox-system get deploy agentio-egress -o json)
jq -e --arg uid "$uid" --arg version "$version" '
  .metadata.uid == $uid and (.spec.template.spec.containers[0].image | endswith(":" + $version))
' <<<"$gateway"

for mode in mode=disabled enabled=false; do
  rendered=$(helm template sandbox-manager "$new" "${args[@]}" --set "agentio.egressGateway.$mode")
  if grep -Eq '^  name: agentio-egress$|policy: GATEWAY' <<<"$rendered"; then
    echo "$mode unexpectedly enabled the gateway or its default route" >&2
    exit 1
  fi
done
if output=$(helm template sandbox-manager "$new" "${args[@]}" --set agentio.egressGateway.mode=gatewayAPI 2>&1); then
  echo "legacy gatewayAPI mode must require explicit migration" >&2
  exit 1
fi
grep -q 'migrate Gateway API resources' <<<"$output"

mtls=agentio.epe.credentialProvider.mtls
for config in "$mtls.source=files,$mtls.secretName=client-test" \
              "$mtls.source=secret,$mtls.secret.name=client-test,$mtls.secret.namespace=sandbox-system"; do
  rendered=$(helm template sandbox-manager "$new" "${args[@]}" --set "enableTLS=true,tls.epe.enabled=true,$config")
  grep -q 'secretName: "client-test"' <<<"$rendered"
  grep -A1 'name: CREDENTIAL_PROVIDER_MTLS_SOURCE' <<<"$rendered" | grep 'value: "secret"'
  grep -A1 'name: CREDENTIAL_PROVIDER_SECRET_NAME' <<<"$rendered" | grep 'value: "client-test"'
  grep -A1 'name: CREDENTIAL_PROVIDER_SECRET_NAMESPACE' <<<"$rendered" | grep 'value: "sandbox-system"'
done
