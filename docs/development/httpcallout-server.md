# Develop an HTTPCallout server

An HTTPCallout server receives a JSON `Invocation` from the Egress Policy Enforcer (EPE) and returns a JSON `Decision`. The wire format is the same over HTTP1, HTTPS HTTP2 and cleartext HTTP2 (h2c); it is not gRPC. This example allows requests by default, rejects the illustrative destination `blocked.example`, and adds a verdict header to the message for the current phase. It is a minimal HTTP-only server: it sets up no TLS listener and no Kubernetes Service.

For a platform-managed processor that needs to keep state across request and response events on one gRPC stream, see [Develop an additional external processor](additional-ext-proc-server.md#choose-an-integration).

## Run the example

Use the Go version in the repository's `go.mod` (currently 1.26.8). Save the following as `/tmp/httpcallout-example.go` and run it from the Agentio repository root so imports resolve against the same checkout as EPE. The protocol types are reused from the implementation, not a separately versioned SDK; an independently built service should pin its Agentio dependency to the release it integrates with.

```go
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
)

func callout(w http.ResponseWriter, r *http.Request) {
	var inv httpcallout.Invocation
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	if err := decoder.Decode(&inv); err != nil {
		http.Error(w, "invalid invocation", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "one JSON document required", http.StatusBadRequest)
		return
	}
	if err := inv.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	builder := httpcallout.Continue(inv.Phase).SetHeader("x-scanner-verdict", "allowed")
	if req := inv.Request; req != nil && (&url.URL{Host: req.Authority}).Hostname() == "blocked.example" {
		builder = httpcallout.Respond(inv.Phase, http.StatusForbidden).
			Reason("blocked_destination").
			Body("blocked by scanner\n")
	}
	decision, err := builder.Build()
	if err != nil {
		log.Printf("build callout decision: %v", err)
		http.Error(w, "invalid decision", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(decision); err != nil {
		log.Printf("write callout decision: %v", err)
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18080", "listen address")
	h2c := flag.Bool("h2c", false, "also accept cleartext HTTP2 prior knowledge")
	flag.Parse()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /callout", callout)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(*h2c)
	server := &http.Server{
		Addr: *listen, Handler: mux, Protocols: protocols,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 90 * time.Second,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 32,
			MaxReceiveBufferPerConnection: 4 << 20,
			MaxReceiveBufferPerStream: 1 << 20,
		},
	}
	log.Printf("callout server listening on %s (h2c=%t)", *listen, *h2c)
	log.Fatal(server.ListenAndServe())
}
```

```sh
go run /tmp/httpcallout-example.go -h2c
```

Without `-h2c`, the server accepts HTTP1 only. With it, the same listener accepts both HTTP1 and HTTP2 prior knowledge, matching EPE's `protocol: HTTP2` with an `http://` URL. h2c provides no TLS encryption; for HTTPS, serve TLS with HTTP2/ALPN enabled and configure the provider's TLS settings.

`Continue(inv.Phase)` targets request mutations in the request phase and response mutations in the response phase. `Respond(inv.Phase, statusCode)` always constructs a local response. Both return a builder with `SetHeader`, `AppendHeader`, `RemoveHeader`, `Body`, `StatusCode` and `Reason` methods; `Build()` supplies the protocol version and checks the existing decision contract. `Body("")` explicitly clears the body, while omitting it leaves the body unchanged. Header operations keep their call order. Invalid combinations, such as `Continue(PhaseRequest).StatusCode(403)` or removing a header from a new local response, return an error from `Build()`.

## Exercise the contract

Both the `Invocation` and the returned `Decision` use `version: "0.1"`. EPE sends a separate POST for each enabled phase reached by the exchange. A request-phase invocation carries `request`. A response-phase invocation carries only the upstream `response` and the available caller context. In both phases, `subject` identifies the caller and `source` describes its network origin as observed by the egress gateway.

| Invocation field | JSON type | Meaning |
| --- | --- | --- |
| `subject.workload.namespace` | string | Namespace of the host workload. |
| `subject.workload.name` | string | Workload instance name. For Kubernetes workloads this is the Pod name. |
| `subject.workload.labels` | object of string values | Labels of the host workload. |
| `subject.sandbox.uid` | string | Discovery UID of the Sandbox executing the request. Compare the full, case-sensitive value. |
| `source.address` | string | Downstream IP address observed by the gateway. |
| `request.method`, `request.scheme` | string | HTTP method and scheme. |
| `request.authority` | string | Value of `:authority`, or HTTP/1 `Host`, including an explicitly supplied port. |
| `request.path` | string | Verbatim `:path`, including any query string, with escaping and parameter order preserved. |
| `response.statusCode` | integer | Upstream HTTP status code. |
| `request.headers`, `response.headers` | object of string arrays | Selected ordinary headers for this phase, keyed by lowercase name. Each array contains all values received for that name in order, including empty values. A single value uses a one-element array. EPE omits an empty map. |
| `request.body`, `response.body` | string | Complete UTF-8 body for this phase. EPE omits the field when collection is disabled and sends `""` for a collected empty body. |

EPE sends the available workload fields and includes `subject.sandbox` only for an explicit, nonempty Sandbox UID. The workload, sandbox, and network metadata are independent. EPE omits empty objects, so a call can carry only `source.address` or only `subject.sandbox.uid`.

The request method, scheme, authority and path, or the response status, are available with header forwarding disabled. To receive `content-type` or `x-request-id`, select the header in the corresponding phase. The response phase reads its headers from the upstream response.

### Request phase

Send a request-phase invocation directly to the server.

```sh
curl -sS http://127.0.0.1:18080/callout \
  -H 'Content-Type: application/json' \
  --data-binary '{
    "version": "0.1",
    "phase": "request",
    "subject": {
      "workload": {"namespace": "default", "name": "agent-demo", "labels": {"app": "agent"}},
      "sandbox": {"uid": "kruise:sbx-42"}
    },
    "source": {"address": "10.0.0.8"},
    "request": {
      "method": "POST",
      "scheme": "https",
      "authority": "allowed.example:8443",
      "path": "/v1/run?tag=a%2Fb&tag=c",
      "headers": {"content-type": ["application/json"], "x-request-id": ["demo-1"]},
      "body": "{\"input\":\"hi\"}"
    }
  }'
```

The server returns this decision to set a request header. An omitted `action` defaults to `continue`.

```json
{
  "version": "0.1",
  "request": {
    "headers": [
      {
        "operation": "set",
        "name": "x-scanner-verdict",
        "value": "allowed"
      }
    ]
  }
}
```

Change `request.authority` to `blocked.example:8443` to receive this decision with HTTP status 200 from the callout server.

```json
{
  "version": "0.1",
  "action": "respond",
  "reason": "blocked_destination",
  "response": {
    "statusCode": 403,
    "body": "blocked by scanner\n"
  }
}
```

EPE returns that 403 to the original caller before the request reaches the upstream. A response-phase handler can also use `respond` to replace an upstream response. An HTTP 403 from the callout endpoint itself triggers the rule's `failStrategy`. The optional `reason` on a `respond` decision provides a short audit explanation of up to 256 bytes.

### Response phase

Send a response-phase invocation directly to the same endpoint. This example includes the upstream body, as EPE would when `response.body.enabled` is true.

```sh
curl -sS http://127.0.0.1:18080/callout \
  -H 'Content-Type: application/json' \
  --data-binary '{
    "version": "0.1",
    "phase": "response",
    "subject": {
      "workload": {"namespace": "default", "name": "agent-demo", "labels": {"app": "agent"}},
      "sandbox": {"uid": "kruise:sbx-42"}
    },
    "source": {"address": "10.0.0.8"},
    "response": {
      "statusCode": 200,
      "headers": {"content-type": ["text/plain"], "set-cookie": ["theme=dark; Path=/", "lang=zh; Path=/"]},
      "body": "hello"
    }
  }'
```

The server returns this decision to set a response header.

```json
{
  "version": "0.1",
  "response": {
    "headers": [
      {"operation": "set", "name": "x-scanner-verdict", "value": "allowed"}
    ]
  }
}
```

To run either example over h2c, add `--http2-prior-knowledge` to the curl command when using an HTTP2-enabled build.

## Connect EPE to the server

Add a provider to AgentioConfig. In Helm values, put this fragment under `agentiod.config.values`.

```yaml
extensionProviders:
  - name: content-scanner
    httpCallout:
      url: http://scanner.agentio-system.svc:18080/callout
      protocol: HTTP2
      timeout: 1s
      http2:
        maxConcurrentStreams: 32
```

Replace the URL with an address reachable from EPE. The service name above assumes you deploy the server behind that Kubernetes Service. For a container deployment, run the server with `-listen :18080 -h2c`; a laptop's `127.0.0.1` is not reachable as localhost from an EPE Pod. If you run the server without `-h2c`, select `HTTP1` instead. The explicit 1s timeout is illustrative; an omitted timeout defaults to 500ms. See [transport configuration and capacity planning](../reference/epe-configuration.md#httpcallout-transport) for pool defaults and tuning.

Add this action to a matching SecurityProfile rule for the selected workload:

```yaml
httpCallout:
  provider:
    name: content-scanner
  request:
    headers:
      enabled: true
      filter:
        allowList: [content-type, x-request-id]
    body:
      enabled: true
      maxBytes: 1048576
  response:
    headers:
      enabled: true
      filter:
        allowList: [content-type, set-cookie]
    body:
      enabled: true
  failStrategy: Block
```

This configuration sends each phase's body and selected headers, as shown in the examples. Set `response: {}` for a response call with only the status code and caller context, or omit `response` to disable that call. The destination must also be permitted by the applicable traffic policy. See [SecurityProfile HTTP callouts](../reference/security-profile.md#http-callouts) for rule placement, phase selection and failure behavior.

## Extend the handler

- Replace the example host comparison with your service's decision logic. For backend calls, propagate `r.Context()` so work can stop when EPE cancels or times out; keep shared state safe for concurrent handlers.
- Treat an absent body as "not collected," distinct from a present empty string. Bodies are complete UTF-8 strings, not base64 or streamed chunks. In the response phase only `response.body` can be present; the original request body is not retained. Enable the corresponding phase body in the policy before relying on it for scanning.
- Set `request` mutations only when continuing the request phase and `response` mutations when continuing the response phase. `respond` instead requires `response.statusCode` and cannot include request mutations. A body mutation replaces the whole body. The builder validates these rules in `Build()`; when constructing `Decision` structs directly, use `Decision.Validate(phase)` in your service's tests.
- The example caps the encoded invocation JSON at 8 MiB, which is separate from the policy's original-body limit. JSON escaping and forwarded headers add bytes, so do not assume an 8 MiB original body fits in an 8 MiB invocation. Size this limit for your policy. EPE separately limits the decision JSON to 1 MiB by default through `HTTP_CALLOUT_MAX_RESPONSE_BYTES`.
- Return a non-2xx status for service failures and a 2xx response with a valid decision for business outcomes. EPE does not follow redirects or retry failed callouts. Keep forwarded bodies, credentials, and cookies out of logs.

For reusable integration testing, the [existing test server](../../test/fixtures/httpcallout/README.md) already provides continue, mutation, denial, delay, reset and malformed-response endpoints, plus configurable HTTP2 streams and receive windows. Its [handler](../../test/fixtures/httpcallout/handler.go) is a larger example using the same production protocol types.
