ARG GO_VERSION=1.26.8
FROM golang:${GO_VERSION} AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY api/dns ./api/dns
COPY pkg/log ./pkg/log
COPY bench/load ./bench/load
COPY bench/dns ./bench/dns
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o /dns-load ./bench/dns/load \
    && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o /dns-upstream ./bench/dns/upstream

FROM scratch
COPY --from=build /dns-load /usr/local/bin/dns-load
COPY --from=build /dns-upstream /usr/local/bin/dns-upstream
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/dns-load"]
