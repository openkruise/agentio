# HTTPCallout API reference

HTTPCallout 0.1 is the HTTP JSON contract between EPE and an HTTPCallout webhook. See [EPE configuration](epe-configuration.md#httpcallout-transport) for provider settings, [SecurityProfile HTTP callouts](security-profile.md#http-callouts) for rule settings, and [Develop an HTTPCallout server](../development/httpcallout-server.md) for a runnable server and wire examples.

## HTTP exchange

EPE sends a POST to the configured provider URL with `Content-Type: application/json` and `Accept: application/json`. The body is one JSON `Invocation`. The webhook returns HTTP 200 with one JSON `Decision`.

EPE sends one invocation per matched rule and enabled direction that the exchange reaches. When EPE receives the request headers, it records the incoming `x-request-id` for the exchange or generates a UUID if the header is absent or empty. The outer `X-Request-ID` carries that value. All callout POSTs for the exchange share this value. Multiple rules can send POSTs with the same ID, and separate exchanges can arrive with the same request ID. Process each POST as a separate invocation. The original `x-request-id` appears in `request.headers` according to the rule's header disclosure settings. If the webhook stores state across POSTs, give it an expiry because the exchange can end before the response invocation.

## Invocation

EPE sends exactly one of `request` or `response`.

| Field | Type | Description | Required |
| --- | --- | --- | --- |
| `request` | object | The request before forwarding. | Request phase |
| `response` | object | The response before forwarding to the caller. | Response phase |
| `subject` | object | Workload or Sandbox identity, when available. | No |
| `source` | object | Network source, when available. | No |

### Caller context

| Field | Type | Description | Required |
| --- | --- | --- | --- |
| `subject.workload` | object | Workload information, when available. | No |
| `subject.workload.namespace` | string | Workload namespace. | No |
| `subject.workload.name` | string | Workload name. In Kubernetes this is the Pod name. | No |
| `subject.workload.labels` | `object<string, string>` | Workload labels. Omitted when empty. | No |
| `subject.sandbox` | object | Sandbox identity, when available. | No |
| `subject.sandbox.uid` | string | Sandbox discovery UID. | When `subject.sandbox` is present |
| `source.address` | string | Caller IP observed by the gateway. | When `source` is present |

### HTTP message

| Field | Type | Description | Required |
| --- | --- | --- | --- |
| `request.method` | string | HTTP method. | Request phase |
| `request.scheme` | string | Request scheme, such as `http` or `https`. | Request phase |
| `request.authority` | string | Request authority, including an explicit port when present. | Request phase |
| `request.path` | string | Request path including the original encoded query string, when present. | Request phase |
| `response.statusCode` | integer | Status code of the response received by EPE. | Response phase |
| `request.headers`, `response.headers` | `object<string, string[]>` | Lowercase header names and their values in gateway order. Omitted when the rule selects no header values for this direction. | No |
| `request.bodyBase64`, `response.bodyBase64` | string | The complete original body encoded with standard Base64. An empty string represents a collected body of zero bytes. | When body collection is enabled for the direction |

## Decision

Return `{"action":"continue"}` to let the exchange proceed without changes from the webhook.

| Field | Type | Description | Required |
| --- | --- | --- | --- |
| `action` | string | `continue` applies mutations and proceeds. `bypass` applies mutations and skips later processing as described below. `respond` returns a local response in either phase. | Yes |
| `request` | object | Request mutations for `continue` or `bypass` in the request phase. | No |
| `response` | object | Upstream response mutations for `continue` or `bypass` in the response phase, or a local response for `respond` in either phase. | With `respond` |
| `reason` | string | Audit note for `respond`. Up to 256 UTF-8 bytes, excluding ASCII control characters. | No |
| `request.headers`, `response.headers` | array of objects | Header operations. EPE applies them in the order given. | No |
| `request.bodyBase64`, `response.bodyBase64` | string | Replacement body in standard Base64. Send an empty string to clear the body. EPE sets the new `Content-Length` when it replaces the body. | No |
| `response.statusCode` | integer | HTTP status from 200 through 599. With `continue` or `bypass`, omit it to keep the upstream status. | With `respond` |

### Bypass timing

Return `{"action":"bypass"}` or use `httpcallout.Bypass(phase).Build()` in Go. The same mutation rules apply as for `continue`. Only `respond` accepts a `reason`.

| When the webhook runs | Effect of `bypass` |
| --- | --- |
| Request headers (request body collection disabled) | Skip the remaining actions in this rule, later rules and pending TCP checks. Earlier actions that asked for the request body still run and can deny the request. Final destination authorization still applies. |
| Request body (request body collection enabled) | Skip later request-body callbacks. EPE has already run the request-header actions and authorized the destination. Their mutations and route selection stand, even for an empty body. |
| Response headers or body | Apply the response changes and skip the remaining response actions. |

A request bypass also limits response processing to earlier actions and the bypassing callout itself. For example, if a later rule blocks `/admin`, a header-only callout can skip that rule. With request body collection enabled, the block runs first and EPE never sends the body to the webhook.

Upgrade EPE before returning `bypass` from a webhook. Older versions treat it as an invalid decision and apply the callout's `failStrategy`.

### Header operations

| Field | Type | Description | Required |
| --- | --- | --- | --- |
| `operation` | string | `set` replaces all values, `append` adds one value, and `remove` deletes all values. For `respond`, use `set` or `append`. | Yes |
| `name` | string | HTTP header name. | Yes |
| `value` | string | Header value. An empty string is valid. Omit this field for `remove`. | With `set` or `append` |

EPE rejects mutations to protected headers such as `Host`, pseudo-headers, `x-envoy*`, and `Content-Encoding`. `Content-Length` and `Transfer-Encoding` can only be removed from an existing message.

## Body limits and failure handling

When body collection is enabled, EPE buffers the complete body before making the POST. Each direction's `body.maxBytes` counts the original bytes (1 MiB by default, 8 MiB maximum). EPE treats an oversized or incomplete body as a callout failure. Size the webhook's request limit for the encoded JSON. EPE separately limits the encoded `Decision` to 1 MiB by default through `HTTP_CALLOUT_MAX_RESPONSE_BYTES`.

To reject a request, return HTTP 200 with a `respond` decision and the status for the original caller. EPE applies the rule's `failStrategy` to failures such as a non-200 webhook response, a timeout, or a `Decision` with unknown fields. The default `Block` returns HTTP 500 to the caller. `Allow` and `Ignore` let the exchange continue after a failed callout. [SecurityProfile HTTP callouts](security-profile.md#http-callouts)
