# Develop an HTTPCallout server

An HTTPCallout lets a SecurityProfile send selected traffic to an HTTP service for a synchronous decision. This example inspects uploads from Pods labeled `app=writer`, rejects a body containing a marker, and adds a header to the upstream response.

HTTPCallout protocol revision `0.1` uses the native Envoy v3 messages directly. The JSON payload omits a separate `version` field. EPE sends one HTTP POST per event with a `ProcessingRequest` body. Return HTTP 200 with one `ProcessingResponse`. For an existing HTTP scanner, implement this exchange in a handler that calls the scanner and maps its verdict to a processing response. A gateway-wide processor that needs request-local state through the response can use a single gRPC stream with `additionalExtProcs`. [Envoy message definitions](https://www.envoyproxy.io/docs/envoy/v1.40.0/api-v3/service/ext_proc/v3/external_processor.proto) · [Choose an integration](additional-ext-proc-server.md#choose-an-integration)

## Run the example

Save this as `/tmp/httpcallout-example.go`. Run it from the Agentio repository root to use the Envoy Go messages and Protobuf version pinned in `go.mod`.

```go
package main

import (
	"bytes"
	"flag"
	"io"
	"log"
	"net/http"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/encoding/protojson"
)

func callout(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
	if err != nil {
		http.Error(w, "cannot read processing event", http.StatusBadRequest)
		return
	}
	var event ext.ProcessingRequest
	if err := protojson.Unmarshal(raw, &event); err != nil {
		http.Error(w, "invalid processing event", http.StatusBadRequest)
		return
	}

	var reply ext.ProcessingResponse
	switch data := event.Request.(type) {
	case *ext.ProcessingRequest_RequestHeaders:
		reply.Response = &ext.ProcessingResponse_RequestHeaders{RequestHeaders: &ext.HeadersResponse{}}
	case *ext.ProcessingRequest_RequestBody:
		if bytes.Contains(data.RequestBody.GetBody(), []byte("do-not-upload")) {
			reply.Response = &ext.ProcessingResponse_ImmediateResponse{ImmediateResponse: &ext.ImmediateResponse{
				Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
				Body:   []byte("blocked\n"),
			}}
		} else {
			reply.Response = &ext.ProcessingResponse_RequestBody{RequestBody: &ext.BodyResponse{}}
		}
	case *ext.ProcessingRequest_ResponseHeaders:
		reply.Response = &ext.ProcessingResponse_ResponseHeaders{ResponseHeaders: &ext.HeadersResponse{
			Response: &ext.CommonResponse{HeaderMutation: &ext.HeaderMutation{
				SetHeaders: []*core.HeaderValueOption{{
					Header:       &core.HeaderValue{Key: "x-upload-verdict", RawValue: []byte("checked")},
					AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
				}},
			}},
		}}
	case *ext.ProcessingRequest_ResponseBody:
		reply.Response = &ext.ProcessingResponse_ResponseBody{ResponseBody: &ext.BodyResponse{}}
	default:
		http.Error(w, "unsupported processing event", http.StatusBadRequest)
		return
	}

	body, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(&reply)
	if err != nil {
		http.Error(w, "cannot encode processing response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(body); err != nil {
		log.Printf("write processing response: %v", err)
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

## Exercise the four events

In a second shell, define this helper to send the examples to the running server. For HTTP/2 prior knowledge, add `--http2-prior-knowledge` to `curl`. EPE uses the same JSON over HTTP/1.1, h2c, and HTTP/2 over TLS.

```sh
post_event() {
  curl -sS http://127.0.0.1:18080/callout \
    -H 'Content-Type: application/json' -H 'Accept: application/json' \
    -H 'X-Request-ID: demo-run-1' --data-binary @-
}
```

EPE generates the outer HTTP `X-Request-ID` once per matched rule and original exchange. All events from that rule share the ID, including across connections. The original client's `x-request-id` is a separate ordinary header and follows the rule's header disclosure settings. An endpoint that keeps state across POSTs should expire it because a local response, cancellation or failure can end an exchange early.

Each enabled direction sends its headers first. The header event's `end_of_stream: true` means that direction ended at the headers. When body collection is enabled and the exchange continues past headers, EPE sends a second POST containing the complete buffered body. `end_of_stream` follows the gateway's event. It is true when the body ends the direction and can be false when trailers follow. EPE sends only header and body events. An omitted `end_of_stream` has the Protobuf default `false`. Enabling both directions and both bodies can produce four independent POSTs for one rule.

Each event carries the available caller context under `metadata_context.filter_metadata["agentio.callout"]`. The optional `subject.workload` contains `namespace`, `name` (the Kubernetes Pod name) and `labels`. `subject.sandbox.uid` is the explicit Sandbox discovery UID. `source.address` is the downstream IP observed by the gateway. EPE omits unavailable context. The examples show a single Pod and Sandbox across all four events.

### 1. Request headers

The gateway observed `POST https://files.example/upload?part=1` with two `x-tag` fields, `first` and `second`. The `headers.headers` array preserves each value as its own entry. `raw_value` encodes the original bytes in base64. The empty protobuf bytes value is represented by an omitted or empty `raw_value`. EPE includes request pseudo-headers and the response `:status` in their respective header events even when ordinary header forwarding is disabled.

```sh
post_event <<'JSON'
{
  "request_headers": {"headers": {"headers": [
    {"key": ":method", "raw_value": "UE9TVA=="},
    {"key": ":scheme", "raw_value": "aHR0cHM="},
    {"key": ":authority", "raw_value": "ZmlsZXMuZXhhbXBsZQ=="},
    {"key": ":path", "raw_value": "L3VwbG9hZD9wYXJ0PTE="},
    {"key": "x-tag", "raw_value": "Zmlyc3Q="},
    {"key": "x-tag", "raw_value": "c2Vjb25k"}
  ]}},
  "metadata_context": {"filter_metadata": {"agentio.callout": {
    "subject": {"workload": {"namespace": "demo", "name": "writer-0", "labels": {"app": "writer"}},
                "sandbox": {"uid": "kruise:sbx-42"}},
    "source": {"address": "10.0.0.8"}
  }}}
}
JSON
```

The server acknowledges the headers and EPE continues processing this request.

```json
{"request_headers": {}}
```

### 2. Request body

The `body` field is base64, including for text and JSON. Here `Yf9i` represents the three bytes `61 ff 62` in hexadecimal.

```sh
post_event <<'JSON'
{
  "request_body": {"body": "Yf9i", "end_of_stream": true},
  "metadata_context": {"filter_metadata": {"agentio.callout": {
    "subject": {"workload": {"namespace": "demo", "name": "writer-0", "labels": {"app": "writer"}},
                "sandbox": {"uid": "kruise:sbx-42"}},
    "source": {"address": "10.0.0.8"}
  }}}
}
JSON
```

The example server allows this upload.

```json
{"request_body": {}}
```

Repeat the request-body POST with `body` set to `ZG8tbm90LXVwbG9hZA==` (`do-not-upload`). The server returns HTTP 200 with the following processing response. EPE sends HTTP 403 and `blocked\n` to the original caller and stops the exchange.

```json
{"immediate_response": {"status": {"code": "Forbidden"}, "body": "YmxvY2tlZAo="}}
```

### 3. Response headers

The upstream returned HTTP 200. EPE sends the upstream headers for this event.

```sh
post_event <<'JSON'
{
  "response_headers": {"headers": {"headers": [
    {"key": ":status", "raw_value": "MjAw"},
    {"key": "content-type", "raw_value": "dGV4dC9wbGFpbg=="}
  ]}},
  "metadata_context": {"filter_metadata": {"agentio.callout": {
    "subject": {"workload": {"namespace": "demo", "name": "writer-0", "labels": {"app": "writer"}},
                "sandbox": {"uid": "kruise:sbx-42"}},
    "source": {"address": "10.0.0.8"}
  }}}
}
JSON
```

The server adds or overwrites `x-upload-verdict: checked` on the response delivered downstream.

```json
{
  "response_headers": {"response": {"header_mutation": {"set_headers": [{
    "header": {"key": "x-upload-verdict", "raw_value": "Y2hlY2tlZA=="},
    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"
  }]}}}
}
```

### 4. Response body

The upstream response body contains `received`.

```sh
post_event <<'JSON'
{
  "response_body": {"body": "cmVjZWl2ZWQ=", "end_of_stream": true},
  "metadata_context": {"filter_metadata": {"agentio.callout": {
    "subject": {"workload": {"namespace": "demo", "name": "writer-0", "labels": {"app": "writer"}},
                "sandbox": {"uid": "kruise:sbx-42"}},
    "source": {"address": "10.0.0.8"}
  }}}
}
JSON
```

The server accepts the response body. EPE delivers it with the header set in the previous event.

```json
{"response_body": {}}
```

To replace a complete body, return `response.body_mutation.body` inside the matching `request_body` or `response_body` reply, with the replacement bytes in base64. For example, `{"response_body":{"response":{"body_mutation":{"body":"b2s="}}}}` replaces the upstream body with `ok`. Use `body_mutation.clear_body: true` to clear it. A response-header reply can overwrite `:status` with a three-digit status code in `raw_value` (for example `MjAx` for 201). Use `immediate_response` for a local reply at any event.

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
            headers: {enabled: true, filter: {allowList: [x-tag]}}
            body: {enabled: true, maxBytes: 1048576}
          response:
            headers: {enabled: true, filter: {allowList: [content-type]}}
            body: {enabled: true}
          failStrategy: Block
```

Use `response: {}` to receive only the response-header event with the upstream status and available caller context. Omit `response` to disable response events. Ordinary header names are matched case-insensitively. Enabling headers without a filter forwards all ordinary headers, including credentials and cookies.

Each phase's `body.maxBytes` bounds the decoded original body (1 MiB by default, 8 MiB maximum). Oversized or incomplete bodies fail the callout. Size the server's HTTP request limit for the encoded JSON, which includes base64 and metadata. The example uses 16 MiB. EPE separately caps the encoded `ProcessingResponse` at `HTTP_CALLOUT_MAX_RESPONSE_BYTES` (1 MiB by default).

A business denial uses HTTP 200 with `immediate_response`. A provider HTTP error, timeout, invalid JSON, mismatched event reply or unsupported response field follows `failStrategy`. `Block` is the default. `Allow` and `Ignore` let the exchange continue after the failed callout. SecurityProfile controls which events EPE requests. Fields such as `mode_override`, `dynamic_metadata` and `clear_route_cache` in a reply cause a protocol error. Use the additional gRPC processor integration for server-selected body subscriptions or per-exchange stream state. [SecurityProfile HTTP callouts](../reference/security-profile.md#http-callouts) · [Additional processor example](additional-ext-proc-server.md)

The [HTTPCallout test server](../../test/fixtures/httpcallout/README.md) also provides mutation, denial, delay and malformed-response endpoints for integration tests.
