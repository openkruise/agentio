#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Integration only. All listeners are on loopback, with synthetic identities.
set -euo pipefail
if [[ $# != 1 ]]; then
  echo "Usage: bash verify.sh OPENSHELL_CHECKOUT" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
for tool in cargo go openssl podman; do
  command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
work=$(mktemp -d)
# The temporary certificate directory is the only mount exposed to Envoy.
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
revision=cc422a58be8d32c3909c9ac1679cb73506bd102e
mkdir "$work/core"
git -C "$1" archive "$revision" | tar -xf - -C "$work/core"
cp -R "$here/adapter" "$work/adapter"
cp "$work/core/Cargo.lock" "$work/adapter/"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$work/target"}
if [[ "$CARGO_TARGET_DIR" != /* ]]; then
  CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR"
fi
cd "$work/adapter"
cargo build
cargo test --locked
"$CARGO_TARGET_DIR/debug/openshell-agentio-callout" >"$work/url" &
pid=$!
for ((i=0;i<100;i++)); do
  kill -0 "$pid"
  if [[ -s "$work/url" ]]; then break; fi
  sleep 0.1
done
read -r AGENTIO_TEST_OPENSHELL <"$work/url"
export AGENTIO_TEST_OPENSHELL
cd "$root"
# A one-use test certificate for both local TLS hops. Only this directory
# beneath the private temp root is mounted in the non-root Envoy container.
export ENVOY_LAB="$work/envoy"
mkdir -m 755 "$ENVOY_LAB"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=api.example.com \
  -addext subjectAltName=DNS:api.example.com \
  -keyout "$ENVOY_LAB/key.pem" -out "$ENVOY_LAB/server.pem" 2>"$work/openssl.log" ||
  { cat "$work/openssl.log" >&2; exit 1; }
chmod 644 "$ENVOY_LAB"/*.pem
export ENVOY_IMAGE=${ENVOY_IMAGE:-$(sed -n 's/^ARG ENVOY_IMAGE=//p' docker/Dockerfile.gateway)}
: "${ENVOY_IMAGE:?Set ENVOY_IMAGE to the Envoy image for this checkout}"
go test -mod=readonly -count=1 -v ./docs/integrations/testdata/openshell
