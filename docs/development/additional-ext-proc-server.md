# Develop an additional external processor

This guide connects a Go gRPC service to an Agentio Envoy egress gateway. The service reads a traffic class from the request and adds it to the upstream response. You can check the result with `curl -i`, even when several requests use the gateway at once.

Use the [plaintext demo](#plaintext-demo) in an isolated test environment or [authenticate the gateway](#authenticate-the-gateway) with a Secret-backed bearer token over TLS. Both modes use the same handler.

## Where to read each field

| Information | Go source | When to read it |
| --- | --- | --- |
| Gateway credential | `metadata.ValueFromIncomingContext(stream.Context(), "authorization")` | Once per gRPC stream, before the first `Recv` |
| Sandbox ID and workload identity | `msg.GetAttributes()["envoy.filters.http.ext_proc"]` | On the request headers event with the configuration below |
| HTTP method, authority, path and selected headers | `event.RequestHeaders.GetHeaders().GetHeaders()` | On the request headers event |
| HTTP status | `event.ResponseHeaders.GetHeaders().GetHeaders()`, key `:status` | On the response headers event |

The bearer token authenticates the caller of `Process`. An HTTP `authorization` header inside a processing message belongs to the business request. Never use it to authenticate the gateway.

For an additional processor, explicitly request `filter_state['agentio.sandbox.id']` in `request.attributes`. This is the Sandbox discovery resource name captured during CONNECT. The gateway also requests workload namespace, name and UID automatically. A workload can have no Sandbox ID. The example logs an empty ID in that case. If your policy requires a Sandbox, reject a missing ID instead of trusting an HTTP header supplied by the workload.

For help choosing an integration, see [Egress gateway extensions](../concepts/egress-gateway-extensions.md).

## Implement the processor

Use the Go toolchain specified in Agentio's `go.mod`. Create an example directory and save the following as `main.go` inside it.

```go
package main

import (
	"crypto/subtle"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"strings"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type processor struct {
	extproc.UnimplementedExternalProcessorServer
	demo bool
}

func attribute(msg *extproc.ProcessingRequest, key string) string {
	fields := msg.GetAttributes()["envoy.filters.http.ext_proc"].GetFields()
	v := fields["filter_state['"+key+"']"]
	if s := v.GetStringValue(); s != "" {
		return s
	}
	return v.GetStructValue().GetFields()["value"].GetStringValue()
}

func header(headers *extproc.HttpHeaders, key string) string {
	for _, h := range headers.GetHeaders().GetHeaders() {
		if h.GetKey() == key {
			if raw := h.GetRawValue(); raw != nil {
				return string(raw)
			}
			return h.GetValue()
		}
	}
	return ""
}

func (p processor) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	if !p.demo {
		token, err := os.ReadFile("/auth/token")
		if err != nil || len(token) == 0 {
			return status.Error(codes.Unavailable, "gateway credential unavailable")
		}
		values := metadata.ValueFromIncomingContext(stream.Context(), "authorization")
		want := append([]byte("Bearer "), token...)
		if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), want) != 1 {
			return status.Error(codes.Unauthenticated, "invalid gateway credential")
		}
	}

	class := "standard"
	var requestID string
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		reply := &extproc.ProcessingResponse{}
		switch event := msg.Request.(type) {
		case *extproc.ProcessingRequest_RequestHeaders:
			headers := event.RequestHeaders
			requestID = header(headers, "x-request-id")
			path, _, _ := strings.Cut(header(headers, ":path"), "?")
			log.Printf("id=%q sandbox=%q workload=%q/%q method=%q authority=%q path=%q",
				requestID, attribute(msg, "agentio.sandbox.id"),
				attribute(msg, "agentio.workload.namespace"), attribute(msg, "agentio.workload.name"),
				header(headers, ":method"), header(headers, ":authority"), path)
			if header(headers, "x-traffic-class") == "preview" {
				class = "preview"
			}
			reply.Response = &extproc.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extproc.HeadersResponse{},
			}
		case *extproc.ProcessingRequest_ResponseHeaders:
			log.Printf("id=%q status=%q class=%q", requestID, header(event.ResponseHeaders, ":status"), class)
			header := &core.HeaderValue{Key: "x-processed-class", RawValue: []byte(class)}
			reply.Response = &extproc.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extproc.HeadersResponse{Response: &extproc.CommonResponse{
					HeaderMutation: &extproc.HeaderMutation{
						SetHeaders: []*core.HeaderValueOption{{Header: header}},
					},
				}},
			}
		default:
			return status.Errorf(codes.Unimplemented, "unexpected processing event %T", event)
		}
		if err := stream.Send(reply); err != nil {
			return err
		}
	}
}

func main() {
	demo := flag.Bool("demo", false, "use plaintext without authentication for local testing")
	flag.Parse()
	var opts []grpc.ServerOption
	if !*demo {
		creds, err := credentials.NewServerTLSFromFile("/tls/tls.crt", "/tls/tls.key")
		if err != nil {
			log.Fatal(err)
		}
		opts = append(opts, grpc.Creds(creds))
	}
	listener, err := net.Listen("tcp", ":9002")
	if err != nil {
		log.Fatal(err)
	}
	server := grpc.NewServer(opts...)
	extproc.RegisterExternalProcessorServer(server, processor{demo: *demo})
	log.Fatal(server.Serve(listener))
}
```

Run these commands in the example directory. The server listens for plaintext gRPC on port 9002. Stop it with Ctrl-C when you are ready to package it.

```sh
go mod init example.com/class-marker
go get github.com/envoyproxy/go-control-plane/envoy@v1.40.0 google.golang.org/grpc@v1.85.0
go mod tidy
go run . -demo
```

The empty request-header reply lets the request continue. On the same stream, the response-header reply sets `x-processed-class`. The gateway configuration below enables those two events. For an example that also requests body events on demand, see the [repository's gRPC processor](../../test/fixtures/extproc/main.go).

## Connect the gateway

Use an Agentio installation with an active primary EPE and an Envoy egress gateway already inspecting HTTP traffic from a test workload. The destination must be allowed by its traffic policy. The [egress gateway setup guide](../tasks/route-traffic-through-egress-gateway.md) covers routing a workload through the gateway.

Save this `Dockerfile` alongside `main.go`.

```dockerfile
FROM golang:1.26.8 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY main.go ./
RUN CGO_ENABLED=0 go build -o /class-marker .

FROM scratch
COPY --from=build /class-marker /class-marker
USER 65532:65532
ENTRYPOINT ["/class-marker"]
```

Set `IMAGE` to a registry tag your cluster can pull and choose the platform of your worker nodes. Build once, then choose **one** deployment mode below.

```sh
export IMAGE=registry.example.com/agentio/class-marker:v1
docker buildx build --platform linux/amd64 --tag "$IMAGE" --push .
```

### Plaintext demo

Use this mode only for testing. Omit both `tls` and `authentication` from the [Helm values](#configure-the-processor) below.

```sh
kubectl -n agentio-system create deployment class-marker --image="$IMAGE" -- /class-marker -demo
kubectl -n agentio-system expose deployment class-marker --port=9002 --target-port=9002
kubectl -n agentio-system rollout status deployment/class-marker --timeout=2m
```

### Authenticate the gateway

This example uses `agentio-system` as Agentiod's root namespace and runs the processor there too. Prepare the server certificate chain (`tls.crt`), private key (`tls.key`) and issuing CA bundle (`ca.crt`). The certificate must include the DNS SAN `class-marker.agentio-system.svc.cluster.local`. Put a dedicated random token in a local file named `token` without the `Bearer` prefix, spaces or a trailing newline. Keep these files out of the image and source control.

```sh
kubectl -n agentio-system create secret generic class-marker-auth --from-file=token
kubectl -n agentio-system create secret tls class-marker-tls --cert=tls.crt --key=tls.key
kubectl -n agentio-system create configmap class-marker-ca --from-file=ca.crt
kubectl -n agentio-system apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: class-marker
spec:
  selector:
    matchLabels: {app: class-marker}
  template:
    metadata:
      labels: {app: class-marker}
    spec:
      containers:
      - name: class-marker
        image: ${IMAGE}
        volumeMounts:
        - {name: auth, mountPath: /auth, readOnly: true}
        - {name: tls, mountPath: /tls, readOnly: true}
      volumes:
      - name: auth
        secret: {secretName: class-marker-auth}
      - name: tls
        secret: {secretName: class-marker-tls}
EOF
kubectl -n agentio-system expose deployment class-marker --port=9002 --target-port=9002
kubectl -n agentio-system rollout status deployment/class-marker --timeout=2m
```

The handler rereads the mounted token for each new stream. Keep the directory mount so Kubernetes can update the file. The gateway and Pod receive Secret updates independently. This single-token example can reject calls during rotation. For uninterrupted rotation, accept both tokens on the server until the gateway has switched, then retire the old one. Existing streams keep their original authentication decision.

### Configure the processor

For a Helm installation, save the following as `class-marker-values.yaml`. If you already use additional processors, include those entries in the list in their intended order. Helm replaces this list on upgrade.

```yaml
agentiod:
  config:
    values:
      additionalExtProcs:
      - name: class-marker
        serviceRef:
          namespace: agentio-system
          name: class-marker
        port: 9002
        tls:
          mode: SIMPLE
          serverName: class-marker.agentio-system.svc.cluster.local
          trustBundle:
            configMapRef:
              name: class-marker-ca
        authentication:
          bearerToken:
            secretRef:
              name: class-marker-auth
              key: token
        request:
          headerMode: SEND
          attributes:
          - "filter_state['agentio.sandbox.id']"
        response:
          headerMode: SEND
        messageTimeout: 1s
        failureModeAllow: false
```

From the Agentio repository root, apply the values to your release. Adjust the release name, namespace and values-file path to match your installation.

```sh
helm upgrade agentio manifests/charts/agentio -n agentio-system \
  --reuse-values -f /path/to/class-marker-values.yaml --wait
```

The default response header mode is `SKIP`, so set it to `SEND` for this handler. With `failureModeAllow: false`, a processor error or timeout fails the affected exchange. A gateway override of `extProc: {}` disables the entire processor chain. [Agentio external processor configuration](../reference/agentio-configuration.md#additional-external-processors)

## Verify the result

Run these commands **inside the test workload**. Set `URL` to an allowed HTTP destination reached through the gateway that returns a successful response.

```sh
URL=http://echo.example.test/
curl -si -H 'x-traffic-class: preview' -H 'x-request-id: demo-1' "$URL"
curl -si "$URL"
```

Look for `x-processed-class: preview` on the first response and `x-processed-class: standard` on the second. If both headers are absent, check that the workload uses the inspecting gateway and that the active configuration enables response headers. If the request starts failing after adding the processor, check the Service's ready endpoints and the processor logs.

From your workstation, run `kubectl -n agentio-system logs deployment/class-marker --tail=20`. For example, a workload without a Sandbox ID might produce these two lines if the gateway preserves the request ID.

```text
id="demo-1" sandbox="" workload="default"/"client" method="GET" authority="echo.example.test" path="/"
id="demo-1" status="200" class="preview"
```

For a Sandbox request, compare `sandbox` with the Sandbox discovery resource name. The example strips the query string and omits credentials and bodies. Redact sensitive path segments before logging in production.

To verify this processor with HTTPS, use the [SNI traffic policy examples](../tasks/configure-additional-ext-procs.md#terminate-https-for-one-host-and-pass-another-through) to select domains for decryption and compare them with domains that pass through as encrypted traffic.

With processors A and B listed in that order, request processing goes from EPE to A to B. Response processing goes from B to A to EPE. A processor can therefore see a header written by its predecessor in that direction. The [processor chain integration test](../../test/e2e/suites/epe/extproc_chain_test.go) exercises both directions through the gateway.
