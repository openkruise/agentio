# EPE request pipeline and forwarding

EPE handles HTTP and HTTPS after TLS termination. An MCP gateway can use a fixed destination and a path rewrite. A model gateway can distribute requests across several destinations that share a TLS identity. Both need the same guarantee. Once a rule selects a backend, credential handling, address authorization and buffered request checks must agree on that selection.

The [request pipeline](../../extensions/epe/pkg/engine/pipeline.go) owns the stages of one request. The [rule engine](../../extensions/epe/pkg/engine/eval.go) owns ordered actions within those stages. This split lets a rule stop evaluation while EPE still checks the final connection target.

## Execution order

```mermaid
flowchart TD
    A[Decode Envoy attributes] --> B[Resolve caller and bind policy snapshot]
    B --> C[Validate response subscriptions]
    C --> D[Run ordered rules and TCP checkpoints]
    D -->|Block| X[Local reply]
    D -->|Completed, bypassed or empty| E[Finalize forwarding]
    E -->|Denied or failed| X
    E -->|Allowed| F{Pending body checks?}
    F -->|No| H[Send final request mutations]
    F -->|Yes| G[Run callbacks inline or resume with buffered body]
    G -->|Denied| X
    G -->|Allowed| H
```

| Component | Responsibility |
| --- | --- |
| [ext_proc adapter](../../extensions/epe/pkg/extproc/request.go) | Decode Envoy messages, reject invalid gateway inputs, translate results, track pending messages and commit audit effects after a successful send. |
| `engine.RequestPipeline` | Resolve context and policy, coordinate rule evaluation and final authorization, and handle an immediately available or deferred request body. |
| `engine.Engine` | Walk the bound units, apply failure policies, fold mutations, retain live body callbacks and bound response dispatch. |
| [Policy binder](../../extensions/epe/pkg/policy/securityprofile/binder.go) | Match the original request, bind each rule's compiled settings and insert TCP checkpoints in profile order. |
| [egressauthz.Aggregate](../../extensions/epe/pkg/filters/egressauthz/egressauthz.go) | Resolve candidate addresses for checkpoints and final authorization, apply the request-bound authorizer and select an allowed address for direct forwarding. |

The server assembles the pipeline once. Its typed dependencies are `ResolveContext`, `ResolvePolicy`, `Rules` and `Authorize`. A new action belongs in the [filter registry](../../extensions/epe/pkg/wiring/wiring.go) when a rule controls whether it runs. A mandatory step that also applies to an empty rule set belongs in the pipeline.

The order is explicit because Envoy can deliver the body and the response in separate messages. Each message has its own processing budget. Header resolution, rule evaluation, final authorization and any inline request body share one budget. A later body message resumes the saved result with a fresh budget.

## State and ownership

The [stream](../../extensions/epe/pkg/engine/filter/stream.go) holds the original request and bound policy snapshot. Filters borrow a read-only view and return mutations. The engine folds the mutations into `RequestHeadersResult` and retains the live callbacks that requested a body.

| Value | Meaning | Lifetime |
| --- | --- | --- |
| `RequestContext.Request` | Original matching input, including the incoming authority and path | Fixed after request preparation |
| `PolicySnapshot` | Ordered units, destination authorizer and stream logger | Bound once per request |
| `RouteMutation.Selection` | Logical destination and the effective weight of the selected entry | Visible as `Stream.Route` to subsequent request filters, checkpoints and body callbacks |
| `UpstreamTarget` | A numeric IP and port, which can arrive from a ServiceEntry, a TCP checkpoint or final authorization | A preselected address still requires authorization. The final address stays fixed across body processing. |
| `ProxySelection` | Forward proxy endpoint and the effective origin authority | Published after all pending body checks allow the request |

The `route` filter picks once per executed action. Its compiled table stores cumulative weight boundaries for lookup. The selection records the entry's own weight, which defaults to 1. Zero-weight entries are disabled. Repeated selections of the same host and port keep the first selection. A different destination or a simultaneous forward proxy causes a conflict.

### Example of a weighted request

Suppose two model backends have relative weights 80 and 20. A request for `api.example.com/v1/chat` selects the second backend. The rule also injects a credential and rewrites the authority and path.

| Stage | Observed value |
| --- | --- |
| Rule matching | `api.example.com/v1/chat` |
| Route selection | `b.internal:9443`, weight 20 |
| Rewritten request | `llm.example.com/openai/v1/chat` |
| Upstream TLS name | `llm.example.com` |
| Authorized direct target | `192.0.2.20:9443`, assuming that address resolves and is allowed |

The address resolver considers only `b.internal` for this selection. A denial or lookup failure ends the request. Switching to the other backend would silently change the weighted choice and could send a credential to a different service.

## Forwarding and termination

[Finalization](../../extensions/epe/pkg/engine/forwarding.go) builds an [authorization view](../../extensions/epe/pkg/engine/filter/request.go) from the folded routing headers and route. A path-only rewrite preserves a preselected endpoint. A host or port change discards the endpoint associated with the old authority. An explicit route replaces the original endpoint and takes precedence over the rewritten authority for direct connections.

1. For direct forwarding, a fixed numeric target supplies a single candidate. Otherwise the resolver uses the selected route or, in its absence, the effective request authority. IPv4 and IPv6 literals skip DNS. Hostnames use IPv4 lookup.
2. Ordered TCP checkpoints share candidate resolution with final authorization. Each checkpoint evaluates the profile prefix reached so far. A later rule may change the target, so the final decision checks the resulting addresses against the visited prefix. A checkpoint that already selected an address keeps that address fixed.
3. The final authorizer pins an allowed address. An empty allowed set returns 403. Resolution and authorization errors produce local failures. The adapter distinguishes an authorization-only pin from a routing action when recording the [audit outcome](epe-audit-delivery.md#outcome-reasons).

For a trusted forward proxy, EPE validates the origin authority. The proxy resolves the origin. Envoy resolves the proxy endpoint and enforces the gateway's mandatory address restrictions.

| Rule outcome | Remaining request processing |
| --- | --- |
| `Continue` | Run subsequent actions and rules. Internal `route` and `rewrite` both use this outcome. |
| `Bypass` | Skip later actions, rules and checkpoints. Preserve prior mutations, pending body checks and the response scope. Final authorization still runs. |
| `Block` | Discard pending changes and send a local reply. A header block skips final authorization. |
| No matching rule | Run the configured final authorizer even when no rule produced a mutation. |

The [proposed SecurityProfile mapping](../reference/security-profile.md#proposed-route-and-rewrite-behavior) ends the rule with `bypass` so that credential handling and rewriting in the same rule can finish. Both actions remain internal EPE filters.

## Body continuation and wire timing

EPE finalizes forwarding before invoking any request-body callback, including callbacks satisfied by an empty end-of-stream request. A CONNECT request that requires HTTP body inspection fails locally because subsequent data belongs to the tunnel.

For a buffered request, the adapter can send the authorized direct address while Envoy holds the body. It withholds pending header changes and proxy metadata until the body checks pass. `ProcessBody` reuses the original filter instances and target. It performs no new policy binding, weighted selection or authorization. A body denial emits a local reply.

Response subscriptions come from the bound configurations before the header walk. The bypass point limits response dispatch even when body processing resumes in a later message.

## Future backend-specific settings

Today all destinations in a rule share its credential and rewrite settings. If destinations gain independent settings, compile a complete, immutable `Unit.Cfgs` row for each backend reference. A specific reference can override the rule's settings even when two references share one host and port.

For static weights, bind one row before computing subscriptions. The route action would then consume that selection without drawing again. Binding must remain free of credential I/O, DNS and execution counters because an earlier rule can still stop evaluation. This keeps failure policies, body callbacks and response subscriptions aligned with the chosen configuration. Dynamic selection and per-backend overrides remain future work.
