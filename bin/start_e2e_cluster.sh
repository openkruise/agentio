#!/usr/bin/env bash
# Copyright 2026 The Kruise Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Each CI runner has a private registry shared with its KinD nodes.
docker run -d --restart=always -p 127.0.0.1:5001:5000 \
  --name "$E2E_REGISTRY_NAME" registry:2.8.3
kind create cluster --name "$E2E_CLUSTER_NAME" --config - <<CONFIG
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry.mirrors."localhost:5001"]
    endpoint = ["http://${E2E_REGISTRY_NAME}:5000"]
CONFIG
docker network connect kind "$E2E_REGISTRY_NAME"

target="localhost:5001/echo:${GITHUB_SHA}"
docker tag "agentio-e2e.local/echo:${GITHUB_SHA}" "$target"
docker push "$target"
digest_ref=$(docker image inspect "$target" --format '{{range .RepoDigests}}{{println .}}{{end}}' |
  grep -m 1 -E '^localhost:5001/echo@sha256:[0-9a-f]{64}$')
echo "AGENTIO_E2E_ECHO_IMAGE=$digest_ref" >> "$GITHUB_ENV"
