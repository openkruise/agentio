# Develop an HTTPCallout server

An HTTPCallout lets a SecurityProfile send selected traffic to an HTTP service for a synchronous decision. This example inspects uploads from Pods labeled `app=writer`, rejects a body containing a marker, and adds a verdict header to the upstream response.

In HTTPCallout 0.1, EPE sends a JSON `Invocation` and expects HTTP 200 with a JSON `Decision`. The invocation contains exactly one of `request` or `response`. The decision requires `action`. Each enabled direction gets one POST when the exchange reaches it. The POST contains the selected headers and, when enabled, the full buffered body. [Egress gateway extensions](../concepts/egress-gateway-extensions.md)

## Run the example

Save this as `/tmp/httpcallout-example.go` and run it from the Agentio repository root with the Go version specified in `go.mod`. The handler uses the same Go message definitions as EPE. Services can implement the JSON contract in any language.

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

```sh
go run /tmp/httpcallout-example.go -h2c
```

## Exercise the two phases

Use this helper to POST each example to the running server. For h2c, add `--http2-prior-knowledge` to `curl`. The JSON contract applies over HTTP/1.1, h2c, and HTTP/2 over TLS.

```sh
post_callout() {
  curl -sS http://127.0.0.1:18080/callout \
    -H 'Content-Type: application/json' -H 'Accept: application/json' \
    -H 'X-Request-ID: demo-run-1' --data-binary @-
}
```

EPE generates the outer `X-Request-ID` for each matched rule and HTTP exchange. Its request and response invocations share that ID. The original client's `x-request-id` follows the rule's ordinary header disclosure settings. If a service keeps state across the two POSTs, give it an expiry because the request can end before the response phase.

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
    "scheme": "https",
    "authority": "files.example",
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

For an upload that reaches the backend, EPE sends the upstream `response` and the available caller context.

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

A `continue` decision can include `request` mutations in the request phase or `response` mutations in the response phase. Operations `set`, `append`, and `remove` apply in listed order. A `bodyBase64` mutation replaces the complete body. Set it to `""` to clear the body. A `respond` decision requires `response.statusCode` and returns a local response in either phase. The optional `reason` supplies a short audit note.

## Connect EPE to the server

Register the endpoint in `AgentioConfig`. In Helm values, put this fragment under `agentiod.config.values`.

```yaml
extensionProviders:
  - name: upload-scanner
    httpCallout:
      url: http://scanner.agentio-system.svc:18080/callout
      protocol: HTTP2
      timeout: 1s
```

Deploy the server behind a Service reachable from EPE. For the sample h2c URL, run the container with `-listen :18080 -h2c`. For a TLS endpoint, select an `https://` URL and configure the provider's TLS settings. The timeout applies separately to each POST and defaults to 500 ms. [HTTPCallout transport](../reference/epe-configuration.md#httpcallout-transport)

Apply this `SecurityProfile` in the workload's namespace. It selects `POST /upload` on `files.example` for `app=writer`. For HTTPS inspection, configure the gateway signing CA and client trust. [Configure client CA trust](../tasks/configure-client-ca-trust.md)

```yaml
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: check-uploads
  namespace: demo
spec:
  selector:
    matchLabels: {app: writer}
  rules:
    - name: upload
      match:
        - domains: [files.example]
          paths: [{type: Exact, value: /upload}]
          methods: [POST]
      actions:
        httpCallout:
          provider: {name: upload-scanner}
          request:
            headers: {enabled: true, filter: {allowList: [content-type, x-tag]}}
            body: {enabled: true, maxBytes: 1048576}
          response:
            headers: {enabled: true, filter: {allowList: [content-type]}}
            body: {enabled: true}
          failStrategy: Block
```

Use `response: {}` to receive the upstream status and caller context. Omit `response` to disable the response call. When headers are enabled without a filter, EPE sends all ordinary headers, including credentials and cookies.

When body collection is enabled, EPE buffers the complete body before making the POST. Each direction's `body.maxBytes` counts the original bytes (1 MiB by default, 8 MiB maximum). An oversized or incomplete body is a callout failure. Size the server's request limit for the encoded JSON. The example accepts 16 MiB. EPE separately limits encoded decisions to 1 MiB by default through `HTTP_CALLOUT_MAX_RESPONSE_BYTES`.

EPE applies the rule's `failStrategy` to non-200 HTTP responses, timeouts, invalid JSON, and invalid decisions such as an empty JSON object. `Block` is the default. `Allow` and `Ignore` let the exchange continue after a failed callout. [SecurityProfile HTTP callouts](../reference/security-profile.md#http-callouts)

The [HTTPCallout test server](../../test/fixtures/httpcallout/README.md) also provides mutation, denial, delay, and malformed-response endpoints.
