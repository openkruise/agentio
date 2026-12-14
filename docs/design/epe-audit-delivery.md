# EPE audit delivery and evaluation details

> Design note. This page records the evaluation and delivery internals behind [Configure EPE audit events](../tasks/configure-epe-audit.md).

## CEL variables and result precedence

`when` must compile to a boolean. A compile error prevents that profile version from loading. A runtime evaluation error drops only that audit event and increments `epe_audit_eval_dropped_total{reason="when_eval"}`.

CEL exposes these variables:

| Variable | Fields |
| --- | --- |
| `result` | `passthrough`, `mutated`, `blocked`, `bypassed`, or `error` |
| `reasons` | List of strings explaining the final stream result, shared by every matched rule |
| `request` | `host`, `port`, `path`, `method`, `scheme`, lowercase `headers`, and first-value `queryParams` |
| `pod` | `name`, `namespace`, `ip`, and `labels` |
| `profile` | `name` and `namespace` |
| `rule` | Matched rule `name` |
| `inputs` | Profile-scoped inputs |

`result` summarizes the final stream outcome, with precedence `error > blocked > mutated > bypassed > passthrough`. A filter that simply continues leaves the result at `passthrough`. This includes Token Transform handling a failure with `Allow` or `Ignore`. Other recorded actions, including a request for a body or an engine-handled fail-open decision, produce `bypassed` when the message stays unchanged. Successful destination authorization and upstream address pinning alone do not count as a mutation. Explicit policy rewrites of headers, bodies, status, or upstream targets do.

`blocked` means EPE sent a local reply that ended forwarding. This includes successful OAuth2 protocol replies as well as denials. Use `"oauth2_responded" in reasons` to identify local OAuth2 replies regardless of their status code.

Go templates use the same data via accessors such as `{{ .Request.Host }}`, `{{ .Request.Header "X-Request-Id" }}`, `{{ .Request.QueryParam "page" }}`, `{{ .Pod.Label "app" }}`, and `{{ .MatchedCriteria.Host }}`. `MatchedCriteria` contains the dimensions of the rule match that fired: host, method, path, port, matched headers, and matched query parameters.

## Data exposure boundaries

EPE deliberately does not expose the sandbox token, request body, credentials, or secrets in this context. Request headers, query values, Pod labels, and profile inputs can still be sensitive. Do not render them into a URL, header, or webhook body unless the receiver is authorized to retain them. Prefer a dedicated HTTPS receiver, minimal fields, and receiver-side access controls.

## Outcome reasons

Use `"request_path_rewritten" in reasons` in CEL or `{{ join "," .Reasons }}` in a webhook template. The access log and webhook receive the same distinct reason codes. The codes describe the stream as a whole, even when a different rule produced the final result.

| Result | Reason codes |
| --- | --- |
| `passthrough` | `no_rule_matched` when no rule matched, `matched_without_mutation` when a rule matched and recorded no action, or `filter_failed_open` when a filter handled its own failure and continued |
| `bypassed` | `explicit_bypass`, `destination_allowed` for a TCP Allow decision, `filter_failed_open`, or `matched_without_mutation` for other recorded actions that left the message unchanged |
| `mutated` | `request_headers_modified`, `request_path_rewritten`, `request_body_replaced`, `response_headers_modified`, `response_status_overridden`, `response_body_replaced`, `upstream_target_overridden` |
| `blocked` | `policy_blocked`, `http_callout_responded`, `oauth2_responded`, `filter_failed_closed`, `egress_denied`, `request_authorization_failed`, `missing_source_identity`, `connect_request_body_unsupported`, `connect_response_body_unsupported`, `invalid_route_upstream`, `invalid_route_mutation`, `conflicting_upstream_target` |
| `error` | `processing_failed`, `ext_proc_receive_failed`, `ext_proc_send_failed`, `stream_interrupted` |

For example, a header change and a path rewrite produce `["request_headers_modified","request_path_rewritten"]`. A later local reply replaces both codes with the block reason. A failed send takes precedence over the attempted reply. If a filter fails open before an explicit bypass, both reasons appear in the bypassed result. When a higher-priority result wins, the access log still records the failed filter in `skipped`.

For a successfully sent local reply, the access log preserves nonempty Envoy response-code details in `responseCodeDetails`. HTTP Callout notes appear there, while the reason code stays `http_callout_responded`.

### Forward proxy actions in the access log

Each entry in `actions` uses `<filter>:<kind>:<unit>`. For example, a rule that sets a request header and selects a forward proxy produces these fields when EPE sends both changes to Envoy.

```json
{
  "actions": [
    "headermutation:mutate:default/payments/route-api#0",
    "proxy:bypass:default/payments/route-api#0"
  ],
  "outcome": "mutated",
  "reasons": ["request_headers_modified", "upstream_target_overridden"]
}
```

`proxy:bypass` means the proxy action stopped evaluation of later rules. It appears even when the rule omits `bypass: true`. Selecting the proxy alone counts as `mutated` because it changes the upstream target. If a pending request-body check denies the request, EPE discards the selection and reports `blocked`.

## Delivery and backpressure

EPE writes a separate structured access log for every successfully handled request-header stream. The log includes `requestID`, `pod`, HTTP method, host, path, matched unit count, final `outcome`, its `reasons`, actions, skipped filters, and an error when present. It uses one worker and a non-blocking queue of 4,096 entries by default; a full queue drops the log entry and increments `epe_audit_log_dropped_total`.

Webhook events are rendered after the final rule outcome, then placed on a non-blocking bounded queue. The defaults are 8,192 entries and 96 workers; the `--audit-webhook-buffer-size` and `--audit-webhook-workers` flags change them. A full queue drops the event rather than delaying the request. On EPE shutdown, accepted work gets up to five seconds to drain; remaining work and late events are dropped. Track `epe_audit_webhook_dropped_total` for `buffer_full`, `draining`, `stopped`, or `shutdown_timeout`.

EPE does not retry audit webhooks. It records a `success`, `http_error`, `transport_error`, or `timeout` in `epe_audit_webhook_dispatched_total`; HTTP responses with status 400 or higher are `http_error`. Rendering failures, non-HTTP(S) URLs, and bodies larger than 64 KiB are dropped before dispatch and reported through `epe_audit_webhook_dropped_total`. EPE verifies HTTPS audit webhook certificates by default; keep `epe.auditWebhook.insecureSkipVerify=false`.

The Helm chart exposes audit-webhook TLS verification as `epe.auditWebhook.insecureSkipVerify`. Audit queue and worker flags still require an explicit container argument override. `epe.env` cannot set command-line flags.
