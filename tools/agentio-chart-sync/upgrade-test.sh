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

for mode in disabled static gatewayAPI; do
  if output=$(helm template sandbox-manager "$new" "${args[@]}" --set "agentio.egressGateway.mode=$mode" 2>&1); then
    echo "expected a migration error for mode=$mode" >&2
    exit 1
  fi
  grep -q 'agentio.egressGateway.mode was removed' <<<"$output"
done
