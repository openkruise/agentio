# Copyright 2026 The Kruise Authors
# SPDX-License-Identifier: Apache-2.0

FROM golang:1.26.8 AS builder
WORKDIR /src
COPY go.mod go.sum ./
# Use the repository's Istio pin and build in its module with its own dependency graph.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download istio.io/istio && \
    cd "$(go list -m -f '{{.Dir}}' istio.io/istio)" && \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags='-s -w' -o /out/ ./pkg/test/echo/cmd/client ./pkg/test/echo/cmd/server && \
    cp tests/testdata/certs/dns/cert-chain.pem /out/cert.crt && \
    cp tests/testdata/certs/dns/key.pem /out/cert.key && \
    cp tests/testdata/certs/dns/root-cert.pem /out/root-cert.pem

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m --uid 1338 application
COPY --from=builder /out/client /out/server /usr/local/bin/
COPY --from=builder /out/cert.crt /out/cert.key /out/root-cert.pem /
USER 1338
ENTRYPOINT ["/usr/local/bin/server"]
