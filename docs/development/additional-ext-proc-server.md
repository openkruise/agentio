# Develop an additional external processor

This guide connects a Go gRPC service to an Agentio Envoy egress gateway. The service reads a traffic class from the request and adds it to the upstream response. You can check the result with `curl -i`, even when several requests use the gateway at once.

## Choose an integration

| What you want to do | Where to implement it |
| --- | --- |
| The platform team wants to mark responses for inspected egress traffic across workloads. The mark depends on the original request. | Use `additionalExtProcs`. The gateway calls the processor directly. Each HTTP exchange has its own bidirectional gRPC stream, so the handler can keep the request's mark in a local variable until the response arrives. |
| The uploads team wants to check the body only when a workload labeled `app=writer` calls `/upload`, and return 403 if the check fails. | Use a `SecurityProfile` with an `httpCallout` action. EPE matches the workload and request before calling the team's HTTP endpoint. A function with an HTTP endpoint can read each Envoy `ProcessingRequest` as JSON and return the corresponding `ProcessingResponse`. |

An additional processor runs after EPE on the request path and can see changes EPE has already made, including injected credentials. Give this role to a service trusted to handle that traffic. For HTTPCallout, the rule chooses the ordinary headers and body disclosed to the endpoint. For each enabled direction, EPE posts a header event and optionally a separate buffered body event. The rule's events share an outer `X-Request-ID`. [Develop an HTTPCallout server](httpcallout-server.md)

## Implement the processor

Use the Go toolchain specified in Agentio's `go.mod`. Create an example directory and save the following as `main.go` inside it.

```go
package main

import (
	"io"
	"log"
	"net"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type processor struct {
	extproc.UnimplementedExternalProcessorServer
}

func (processor) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	class := "standard"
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
			for _, h := range event.RequestHeaders.GetHeaders().GetHeaders() {
				if h.GetKey() == "x-traffic-class" && string(h.GetRawValue()) == "preview" {
					class = "preview"
				}
			}
			reply.Response = &extproc.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extproc.HeadersResponse{},
			}
		case *extproc.ProcessingRequest_ResponseHeaders:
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
	listener, err := net.Listen("tcp", ":9002")
	if err != nil {
		log.Fatal(err)
	}
	server := grpc.NewServer()
	extproc.RegisterExternalProcessorServer(server, processor{})
	log.Fatal(server.Serve(listener))
}
```

Run these commands in the example directory. The server listens for plaintext gRPC on port 9002. Stop it with Ctrl-C when you are ready to package it.

```sh
go mod init example.com/class-marker
go get github.com/envoyproxy/go-control-plane/envoy@v1.40.0 google.golang.org/grpc@v1.85.0
go mod tidy
go run .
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

Set `IMAGE` to a registry tag your cluster can pull and choose the platform of your worker nodes. These commands deploy the processor and create its ClusterIP Service in `agentio-system`.

```sh
export IMAGE=registry.example.com/agentio/class-marker:v1
docker buildx build --platform linux/amd64 --tag "$IMAGE" --push .
kubectl -n agentio-system create deployment class-marker --image="$IMAGE"
kubectl -n agentio-system expose deployment class-marker --port=9002 --target-port=9002
kubectl -n agentio-system rollout status deployment/class-marker --timeout=2m
```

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
        request:
          headerMode: SEND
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
curl -si -H 'x-traffic-class: preview' "$URL"
curl -si "$URL"
```

Look for `x-processed-class: preview` on the first response and `x-processed-class: standard` on the second. If both headers are absent, check that the workload uses the inspecting gateway and that the active configuration enables response headers. If the request starts failing after adding the processor, check the Service's ready endpoints and the processor logs.

With processors A and B listed in that order, request processing goes from EPE to A to B. Response processing goes from B to A to EPE. A processor can therefore see a header written by its predecessor in that direction. The [processor chain integration test](../../test/e2e/suites/epe/extproc_chain_test.go) exercises both directions through the gateway.
