# Develop an HTTPCallout server

An HTTPCallout lets a SecurityProfile send selected traffic to an HTTP service for a synchronous decision. This guide deploys an upload scanner, connects it to EPE, and verifies that the gateway adds a verdict header to allowed responses and rejects uploads containing a test marker.

In HTTPCallout 0.1, EPE sends a JSON `Invocation` and expects HTTP 200 with a JSON `Decision`. The invocation contains exactly one of `request` or `response`. The decision requires `action`. For help choosing an integration, see [Egress gateway extensions](../concepts/egress-gateway-extensions.md).

## Before you begin

- Use an Agentio Envoy egress gateway with active EPE and a test workload enrolled in the data plane. Follow [Route traffic through an egress gateway](../tasks/route-traffic-through-egress-gateway.md) to set up routing and the `AGENTIO_DEMO_NAMESPACE`, `AGENTIO_WORKLOAD_LABEL`, `AGENTIO_WORKLOAD_POD`, and `AGENTIO_WORKLOAD_CONTAINER` variables.
- Use a test HTTP origin that accepts POST and returns a successful status for a JSON upload. Route that origin's hostname through the gateway for the test workload and allow it in the workload's policies. Use this hostname in place of `uploads.example.test` below.
- Run the build and Helm commands from the Agentio repository root. Use the Go toolchain specified in `go.mod` and a container registry the cluster can pull from. The deployment uses a standalone Helm release named `agentio` in `agentio-system`.

## Implement the webhook

Save this example as `/tmp/httpcallout-example.go`. The handler uses the same Go message definitions as EPE. Services can implement the JSON contract in any language.

```go
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/openkruise/agentio/extensions/epe/pkg/filters/httpcallout"
)

func callout(w http.ResponseWriter, r *http.Request) {
	var inv httpcallout.Invocation
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&inv); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid invocation JSON", http.StatusBadRequest)
		return
	}
	if err := inv.Validate(); err != nil {
		http.Error(w, "invalid invocation", http.StatusBadRequest)
		return
	}

	phase := inv.Phase()
	reply := httpcallout.Continue(phase)
	if inv.Request != nil {
		if body := inv.Request.Body; body != nil && bytes.Contains(*body, []byte("do-not-upload")) {
			reply = httpcallout.Respond(phase, http.StatusForbidden).Reason("blocked_upload").Body("blocked by scanner\n")
		}
	} else {
		reply.SetHeader("x-upload-verdict", "checked")
	}
	decision, err := reply.Build()
	if err != nil {
		http.Error(w, "cannot build decision", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(decision); err != nil {
		log.Printf("write decision: %v", err)
	}
}

func main() {
	addr := flag.String("listen", "127.0.0.1:18080", "listen address")
	h2c := flag.Bool("h2c", false, "also accept cleartext HTTP/2")
	flag.Parse()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /callout", callout)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(*h2c)
	server := &http.Server{
		Addr: *addr, Handler: mux, Protocols: protocols,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
```

## Deploy the webhook

Set `IMAGE` to a registry tag you can push to and set `ARCH` to match your worker nodes. Build the server and package the Linux binary in a container.

```sh
IMAGE=registry.example.com/agentio/upload-scanner:v1
ARCH=amd64
BUILD_DIR=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build \
  -o "$BUILD_DIR/upload-scanner" /tmp/httpcallout-example.go

cat > "$BUILD_DIR/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY upload-scanner /upload-scanner
USER 65532:65532
ENTRYPOINT ["/upload-scanner"]
CMD ["-listen", ":18080", "-h2c"]
DOCKERFILE

docker buildx build --platform "linux/$ARCH" --tag "$IMAGE" --push "$BUILD_DIR"
```

Create the Deployment and a ClusterIP Service for EPE.

```sh
kubectl -n agentio-system create deployment upload-scanner --image="$IMAGE"
kubectl -n agentio-system expose deployment upload-scanner --port=18080 --target-port=18080
kubectl -n agentio-system rollout status deployment/upload-scanner --timeout=2m
```

## Register the provider

Save these Helm values as `upload-scanner-values.yaml`. If you already configured other providers in `agentiod.config.values.extensionProviders`, include those entries as well because Helm replaces the list.

```yaml
agentiod:
  config:
    values:
      extensionProviders:
        - name: upload-scanner
          httpCallout:
            url: http://upload-scanner.agentio-system.svc:18080/callout
            protocol: HTTP2
            timeout: 1s
```

The sample uses cleartext HTTP/2 (h2c) for the webhook connection. The provider timeout applies to each POST and defaults to 500 ms. For an HTTPS webhook, configure an `https://` URL and the provider's TLS settings. [HTTPCallout transport](../reference/epe-configuration.md#httpcallout-transport)

```sh
helm upgrade agentio manifests/charts/agentio -n agentio-system \
  --reuse-values -f upload-scanner-values.yaml --wait
```

## Select the traffic

Set the host and path to the routed upload endpoint you chose. Apply a SecurityProfile in the test workload's namespace.

```sh
UPLOAD_HOST=uploads.example.test
UPLOAD_PATH=/upload
UPLOAD_URL="http://${UPLOAD_HOST}${UPLOAD_PATH}"

kubectl apply -f - <<EOF
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: check-uploads
  namespace: "${AGENTIO_DEMO_NAMESPACE}"
spec:
  selector:
    matchLabels: {app: "${AGENTIO_WORKLOAD_LABEL}"}
  rules:
    - name: upload
      match:
        - domains: ["${UPLOAD_HOST}"]
          paths: [{type: Exact, value: "${UPLOAD_PATH}"}]
          methods: [POST]
      actions:
        httpCallout:
          provider: {name: upload-scanner}
          request:
            headers: {enabled: true, filter: {allowList: [content-type]}}
            body: {enabled: true, maxBytes: 1048576}
          response: {}
          failStrategy: Block
EOF
```

The request invocation includes the selected header and buffered upload. When headers are enabled without a filter, EPE sends all ordinary headers, including credentials and cookies. The scanner only needs to set a header on the way back, so `response: {}` enables the response invocation with the status and caller context. Omit `response` when you only want to process requests.

## Verify through the gateway

Send both uploads from the test workload. Use the same shell as the previous step so the workload and URL variables are set.

```sh
kubectl exec -n "$AGENTIO_DEMO_NAMESPACE" "$AGENTIO_WORKLOAD_POD" \
  -c "$AGENTIO_WORKLOAD_CONTAINER" -- curl -siS --noproxy '*' --max-time 10 \
  -H 'Content-Type: application/json' --data-binary '{"ok":true}' "$UPLOAD_URL"

kubectl exec -n "$AGENTIO_DEMO_NAMESPACE" "$AGENTIO_WORKLOAD_POD" \
  -c "$AGENTIO_WORKLOAD_CONTAINER" -- curl -siS --noproxy '*' --max-time 10 \
  -H 'Content-Type: application/json' --data-binary '{"note":"do-not-upload"}' "$UPLOAD_URL"
```

- The first upload reaches the origin. The response keeps the origin's successful status and includes `x-upload-verdict: checked`.
- The second upload returns HTTP 403 with `blocked by scanner`. EPE sends this response before forwarding the upload.

If the verdict header is absent, confirm that the test Pod matches the profile, the host and path match the rule, and the gateway inspects that traffic. If you get HTTP 500, check the provider configuration, the Service's ready endpoints, and the webhook logs. Retry after Agentio has observed the new configuration.

To test an HTTPS origin, use its HTTPS URL and make sure the gateway terminates TLS for the host and the workload trusts the signing CA. [TLS termination for HTTPS inspection](../reference/agentio-configuration.md#tls-termination-for-https-inspection) · [Configure client CA trust](../tasks/configure-client-ca-trust.md)

## Test the JSON contract locally

To exercise the handler directly, run it from the repository root in one terminal.

```sh
go run /tmp/httpcallout-example.go -h2c
```

In another terminal, use this helper to POST each example. These examples show the JSON sent by EPE and the HTTP status returned by the webhook. For h2c, add `--http2-prior-knowledge` to `curl`. The JSON contract is the same over HTTP/1.1, h2c, and HTTP/2 over TLS.

```sh
post_callout() {
  curl -siS http://127.0.0.1:18080/callout \
    -H 'Content-Type: application/json' -H 'Accept: application/json' \
    -H 'X-Request-ID: demo-run-1' --data-binary @-
}
```

For each matched rule, EPE sends a POST for each enabled direction the exchange reaches. The two invocations share an EPE-generated `X-Request-ID` HTTP header. The original client's `x-request-id` follows the rule's ordinary header disclosure settings. If a service keeps state across the two POSTs, give it an expiry because the request can end before the response phase.

`subject.workload` includes the workload namespace, name, and labels when available. `subject.sandbox.uid` identifies the Sandbox, and `source.address` is the caller IP observed by the gateway. The request `authority` includes an explicit port when present. `path` preserves the query string and its encoding.

Header values are arrays of strings, one entry per value in the order EPE received them. `bodyBase64` contains the original bytes encoded with standard Base64. An absent field means the rule did not collect a body. An empty string means it collected a body of zero bytes.

### Request phase

This POST represents a request containing `{"ok":true}`. The scanner can use `content-type` and the decoded body in the same handler call.

```sh
post_callout <<'JSON'
{
  "subject": {
    "workload": {"namespace": "demo", "name": "writer", "labels": {"app": "writer"}},
    "sandbox": {"uid": "kruise:sbx-demo"}
  },
  "source": {"address": "10.0.0.8"},
  "request": {
    "method": "POST",
    "scheme": "http",
    "authority": "uploads.example.test",
    "path": "/upload",
    "headers": {"content-type": ["application/json"], "x-tag": ["first", "second"]},
    "bodyBase64": "eyJvayI6dHJ1ZX0="
  }
}
JSON
```

The handler returns `{"action":"continue"}` and EPE forwards the upload.

Send the same invocation with `bodyBase64` set to `ZG8tbm90LXVwbG9hZA==` to test a denial. The webhook returns HTTP 200 and this decision. EPE sends the 403 and decoded body to the original caller before forwarding.

```json
{
  "action": "respond",
  "reason": "blocked_upload",
  "response": {"statusCode": 403, "bodyBase64": "YmxvY2tlZCBieSBzY2FubmVyCg=="}
}
```

### Response phase

For an upload that reaches the backend, EPE sends the `response` and the available caller context. This example includes the optional headers and body that EPE sends when the rule enables their collection.

```sh
post_callout <<'JSON'
{
  "subject": {
    "workload": {"namespace": "demo", "name": "writer", "labels": {"app": "writer"}},
    "sandbox": {"uid": "kruise:sbx-demo"}
  },
  "source": {"address": "10.0.0.8"},
  "response": {
    "statusCode": 200,
    "headers": {"content-type": ["text/plain"]},
    "bodyBase64": "c3RvcmVkCg=="
  }
}
JSON
```

The handler returns a response mutation. EPE adds the verdict header to the original response.

```json
{
  "action": "continue",
  "response": {
    "headers": [{"operation": "set", "name": "x-upload-verdict", "value": "checked"}]
  }
}
```

## Decision fields and limits

| Action | Fields |
| --- | --- |
| `continue` | Omit mutations to continue without changes from the webhook. To change the message, use `request` for a request invocation or `response` for a response invocation. |
| `respond` | Return a local response in either phase. Include `response.statusCode` and optionally set or append response headers, set `response.bodyBase64`, or supply a top-level `reason` of up to 256 bytes for audit logs. |

`response.statusCode` accepts values from 200 through 599. A `bodyBase64` mutation replaces the complete body. Set it to `""` to clear the body. EPE sets the new `Content-Length` when it replaces a body.

Header operations apply in listed order. `set` replaces all values and `append` adds a value. Both require a string `value`. `remove` drops all values and takes only the header name. Use `remove` on an existing message with `continue`. EPE rejects mutations to protected headers such as `Host`, pseudo-headers, `x-envoy*`, and `Content-Encoding`. It rejects attempts to set or append `Content-Length` or `Transfer-Encoding`.

When body collection is enabled, EPE buffers the complete body before making the POST. Each direction's `body.maxBytes` counts the original bytes (1 MiB by default, 8 MiB maximum). An oversized or incomplete body is a callout failure. Size the server's request limit for the encoded JSON. The example accepts 16 MiB. EPE separately limits encoded decisions to 1 MiB by default through `HTTP_CALLOUT_MAX_RESPONSE_BYTES`.

To deny an upload, return HTTP 200 with a `respond` decision and the status to send to the caller. EPE applies the rule's `failStrategy` to failures such as a webhook HTTP 403, a timeout, or a `Decision` with unknown fields. The default `Block` returns HTTP 500 to the caller. `Allow` and `Ignore` let the exchange continue after a failed callout. [SecurityProfile HTTP callouts](../reference/security-profile.md#http-callouts)

The [HTTPCallout test server](../../test/fixtures/httpcallout/README.md) also provides mutation, denial, delay, and malformed-response endpoints.
