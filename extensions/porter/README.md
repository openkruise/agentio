# Agentio Porter

Porter is the Rust connection processor. It resolves the source Workload and its SNI/TCP policies for the gateway's outer HBONE CONNECT request. It implements standard Envoy ext_proc on `127.0.0.1:9002`; application HTTP processing remains with EPE or the configured HTTP ext_proc provider.

Select the gateway contract at startup with `--gateway=agentio-egress|agentgateway` (default: `agentio-egress`). Official agentgateway deployments use `--gateway=agentgateway` and invoke Porter before their HTTP policy processor. The proxy supplies `agentio.peer.certificate`, `agentio.peer.principal` and `agentio.downstream.ip` under the existing `filter_state['…']` attribute names from authenticated connection context. Porter resolves Workload identity with the same discovery and certificate checks as CONNECT, returning canonical identity without SNI metadata. It rejects Sandbox identity. The proxy's second ext-proc phase maps `extproc.agentio.workload` into EPE Workload attributes. No proxy source patch is required. HTTP calls do not count as CONNECT attempts; no HTTP-specific metrics are added.

The agentgateway check runs after outer CONNECT acceptance, before forwarding each HTTP request; it does not authorize TCP/TLS passthrough, restore an original hostname from an IP, or bind later Host/route rewrites to the authorized address. Full EPE final-destination enforcement remains separate. TrafficPolicy remains independently enforced by the sandbox data plane.

The gateway passes Envoy's TLS-verified peer certificate to Porter using `%DOWNSTREAM_PEER_CERT%` in CONNECT-local filter state. Porter reads the existing non-critical JSON instance extension (`1.3.6.1.4.1.57874.5.1`): `registry` names a trusted source registry and its installation/cluster scope, and `uid` is the immutable, non-reused instance key within that registry. Neither field assumes Kubernetes. The optional `role` is not part of the lookup key. For example, Kubernetes uses `kubernetes/<cluster-id>` plus the actual Pod UID; another runtime can use its own registry and instance UID. The issuer must attest these claims; a CSR cannot authorize its own identity.

Porter demands WDS through the UID alias `workload/<registry>/<escaped-source-uid>`, using the control-plane-issued alias as the authoritative mapping to the workload. The xDS client resolves the requested alias and rejects ambiguous mappings; no duplicate instance identity is carried in the workload payload. The source UID is percent-encoded using RFC 3986 unreserved characters; the registry retains its path separators. For example, registry `kubernetes/demo` and source UID `pod-123` produce `workload/kubernetes/demo/pod-123`. The WDS resource name remains unchanged. Deleted instances and mismatching replacements reject CONNECT, including when a new instance reuses the same workload name. Names and namespaces come from the resolved WDS resource; CONNECT name headers do not override certificate identity. The control plane publishes the UID alias independently of optional workload-label configuration.

Only certificates without the instance extension use physical peer IP plus certificate principal to resolve the Workload. Native gateways do not capture workload name/namespace CONNECT headers, and Porter does not consume those attributes. Unknown or ambiguous IPs, host-network workloads and identity mismatches reject that IP fallback. This fallback requires direct sidecar connections with the source Pod IP preserved; it does not resolve through SNAT or intermediate proxies. Malformed certificates/extensions, missing certified instances and instance mismatches never fall back. Shared ambient ztunnels still need per-instance certificate issuance and caching before they can stop relying on source-IP preservation. This change does not alter certificate issuance or migrate substrate's distinct ActorIdentity OID.

The certificate authenticates the Workload/attester, not each Sandbox. The optional `X-AGENTIO-SANDBOX-ID` CONNECT header selects the Sandbox for that tunnel. Porter requires its WDS attester binding to match the resolved Workload; an absent, unassigned or differently bound Sandbox is rejected. Multiple Sandboxes can share one Workload certificate, while each CONNECT selects exactly one Sandbox. `X-AGENTIO-SANDBOX-TOKEN` remains available to downstream EPE; it does not select or authenticate the Workload. Sandbox ID and token are hashable filter state shared once with the next internal listener so internal connection pools cannot reuse another Sandbox's context. Policies and workload labels come from discovery, not client assertions. Porter ignores SNI supplied in request headers. The gateway exposes certificate principals as `agentio.peer.principal` and `agentio.local.principal`; Porter reads only `agentio.peer.principal`. Custom CEL expressions for the new gateway must use these keys.

Porter loads the Workload’s ordered SecurityProfile references followed by the Sandbox’s inline SecurityProfile and returns their grouped SNI/TCP policies as a JSON string in `agentio:connection:policy` dynamic metadata. Consumers reading raw ext_proc metadata must decode this string to access `profiles`. Each profile retains its source UID and rule order. Porter does not emit the legacy flat SNI policy or a precomputed original-destination TCP decision. After ext_proc, the gateway copies the resolved Workload UID, name, namespace and certified instance alias into hashable filter state shared once with the next internal listener for EPE and connection isolation, even when SNI policy is disabled. A selected Sandbox ID is published as `agentio.sandbox.id` in dynamic metadata only after successful binding and policy checks, then copied into `agentio.sandbox.id` before rate limiting and internal connection creation. Porter does not return workload labels. EPE demands the Workload by UID to obtain current metadata and SecurityProfile references. After TLS termination, the gateway explicitly relays Workload UID, name, namespace, Sandbox ID, metadata and token once more to the final internal listener. These fields remain readable by EPE and access logs there, but are not shared with external upstream connections and do not partition their pools. The peer certificate itself is not shared with inner connections. The current gateway registers `%DYNAMIC_METADATA(agentio:connection:policy)%` in its worker-local connection-policy store and shares only a hashable `agentio.connection.policy_hash` reference before opening the internal connection. The CONNECT and TCP filters retain that immutable snapshot until the last consumer exits. The module does not accept the flat SNI format as a fallback. The Rust listener module evaluates Envoy TLS inspector's actual SNI and writes `agentio.tls.action` to select termination, explicit passthrough, fallthrough or denial. For native gateways, the Envoy matcher applies gateway exclusions only to the termination decision; exclusions cannot override policy denial. An empty `profiles` list selects fallthrough; missing or malformed connection policy denies detected TLS.

When `AGENTIO_SANDBOX_MODE=true` and the HBONE request omits `X-AGENTIO-SANDBOX-ID`, Porter queries the Sandbox alias `<namespace>/<name>` from the authenticated Workload's WDS identity. CONNECT name headers cannot override this lookup. A match must attest that same Workload; Porter includes its inline Sandbox SecurityProfile and publishes its canonical ID. Only an explicit not-found response permits Workload-only processing; pending discovery, timeouts, ambiguous aliases and mismatched bindings fail closed. An explicit Sandbox ID never falls back on lookup failure. This fallback applies only to the agentio-egress gateway contract.

The optional `sandbox` metadata object contains the selected canonical ID (`{"sandbox":{"id":"kruise:..."}}`), including a selection resolved by Workload name, and is omitted when no Sandbox identity is selected. Metadata readers use `%DYNAMIC_METADATA(agentio:sandbox:id)%`. The filter-state key is `agentio.sandbox.id`.

Workload metadata separates its WDS resource name from its immutable UID:

```json
{
  "workload": {
    "resource_name": "demo//Pod/default/example",
    "uid": "workload/kubernetes/demo/pod-123",
    "name": "example",
    "namespace": "default"
  }
}
```

`workload.uid` is the complete opaque Agentio identity, including the registry scope; it is not a bare Kubernetes Pod UID. It is omitted when resolution uses peer IP without a certificate instance extension. A same-name Pod replacement retains `resource_name` and gets a new UID. The Envoy gateway maps `%DYNAMIC_METADATA(agentio:workload:resource_name)%` to the internal WDS lookup key `agentio.workload.uid`, and `%DYNAMIC_METADATA(agentio:workload:uid)%` to `agentio.workload.instance` for connection isolation. Agentgateway maps `extproc.agentio.workload.resource_name` to EPE's Workload UID attribute. Internal WDS and EPE UID fields continue to mean the discovery resource name.

Porter includes `sniPolicy.rules` and `tcpPolicy` in each projected connection profile. Agentiod's `AGENTIO_ENABLE_SNI_TRAFFIC_POLICY` controls SNI policy evaluation in the gateway.

Workload, Sandbox and SecurityProfile subscriptions start with a subscribe/unsubscribe `*` handshake to disable wildcard discovery, then demand only named resources. The demand cache keeps subscriptions while retained and receives policy updates and removals. After ADS disconnects, cached resources remain usable for at most 5 seconds; successful ADS stream establishment or expiry of that grace period clears them, whichever happens first. Failed reconnect attempts do not extend the grace period. Cached bindings and policies can authorize new requests during this window even if they changed or were deleted while disconnected. The default processing budget is 4 seconds; Envoy allows 5 seconds and uses `failure_mode_allow: false`. Policy changes apply to new CONNECT requests.

The projected gateway Pod token authenticates ADS. Agentiod verifies Pod identity and Gateway membership before accepting `agentio-porter~<Pod IP>~<Pod name>.<namespace>~<DNS domain>`; Envoy and Porter share the `ClientAgentioEgress` class, which allows Envoy xDS resources plus Workload, Sandbox, TrafficPolicy and SecurityProfile. Porter subscribes only to Workload, Sandbox and SecurityProfile. No Kubernetes read RBAC is needed. `--cluster-id` must match Agentiod because Workload resource names use `<cluster-id>//Pod/<namespace>/<name>`.

Both static and Gateway API chart deployments include Porter with the gateway's token and CA volumes. Configure `egressGateway.porter.image`, `.resources` and `.cache` (`idleTTL: 10m`, `maxEntries: 0`; no entry-count limit, with idle subscriptions evicted after ten minutes). A manual deployment sets `POD_NAME`, `POD_NAMESPACE`, `POD_UID`, `POD_IP`, `--xds-address` and `--cluster-id`. The health listener on port 9003 serves gRPC `readiness` after all discovery watches synchronize, and `liveness` for process health. Do not expose the processing port through a Service.

The gateway requires Kubernetes native sidecar support (`SidecarContainers`). Porter runs in `initContainers` with `restartPolicy: Always`; the gateway stays in `containers`. On normal Pod deletion, kubelet stops Porter only after the gateway exits, keeping discovery available to CONNECT requests already in progress during gateway drain. Porter readiness still gates Pod readiness. The Pod termination budget is shared: gateway-agent caps drain at the total budget minus ten seconds, reserving five seconds for gateway cleanup and five for Porter shutdown. With the default 30-second budget, drain is capped at 20 seconds. Force deletion, node failure and independent Porter restarts are outside this ordering guarantee.

Run the deletion regression against an existing Linux KinD cluster from the repository root:

```sh
bin/test_porter_shutdown.sh YOUR_KIND_CLUSTER YOUR_GATEWAY_IMAGE YOUR_PORTER_IMAGE
```

The supplied images must exist in local Docker and match the node architecture. The script requires Go, Helm, Docker and KinD. It borrows one node and creates only a temporary namespace, using the rendered production Deployment's container placement and termination budget. The test runs real gateway-agent, Envoy and Porter with test CA/ADS servers: it blocks a cold WDS response, deletes the Pod, checks Porter/ADS availability during drain, releases the response, completes the CONNECT tunnel and its HTTP response, then checks both container exit statuses and ordering. It also performs a fresh Porter demand during drain. The fixture replaces control-plane authentication and inventory; this is a shutdown regression, not a scale or full product test. Presubmit runs it in the existing `sidecar-auto` environment before the product suites.

`AGENTIO_SANDBOX_MODE` defaults to `false`: Porter discovers Workloads without sending Sandbox initialization or lookup requests, and readiness does not wait for Sandbox discovery. Requests selecting a Sandbox are rejected in this mode. Set it to `true` to enable Sandbox identity and policy discovery alongside Workloads. The chart propagates `sandbox.enabled` to Porter; the agentgateway contract remains Workload-only.

## CONNECT destination decision

Porter consumes `agentio.security.SecurityProfile`, containing preprocessed SNI
and ordered TCP policies alongside HTTP `policy_json`. Porter does not parse or
retain the HTTP JSON in its compiled view. Workload extensions carry an ordered `PolicyReference`;
Porter discovers those shared profiles on demand. Sandbox extensions embed one
SecurityProfile and retain the existing attester/readiness lifecycle. Shared
profile updates, including SNI changes, leave Workloads unchanged when the
binding and UID stay the same. Adjacent SNI rules with the same action
and port set merge their domains; intervening rules retain their precedence.
It does not subscribe to or evaluate TrafficPolicy; `ENABLE_TRAFFIC_POLICY` is removed.
TrafficPolicy retains its sandbox execution point and ingress/egress semantics.

CONNECT authority defaults to IPv4 `IP:port` or IPv6 `[IP]:port` with a port in
1–65535. With `enableHostnameConnect: true`, the native gateway sets
`x-agentio-enable-hostname-connect: true` on the internal ext_proc gRPC stream
to allow `hostname:port`. A client CONNECT header cannot enable this option.
After authentication and policy discovery, Porter looks up
hostnames as absolute names within the remaining request timeout. The process
shares one Hickory resolver with its own DNS cache, independent of Envoy's
`dnsCache`. At most 4096 lookups may be outstanding. An unavailable slot,
timeout, lookup failure or missing IPv4 answer returns HTTP 503. Porter sends
the first IPv4 address with the original port as `agentio:resolved_address`
only for hostname targets. IP literals skip DNS and omit this field.

Shared Workload rules precede Sandbox rules. The first matching
CIDR/port clause decides, and an empty or unmatched chain allows. Missing or
unavailable referenced profile fails the request; it never means an empty chain.

After identity and Sandbox binding validation, Porter accepts CONNECT and returns the ordered, grouped SNI/TCP view under `agentio:connection:policy`. The current gateway shares it through a worker-local store and `agentio.connection.policy_hash`; the Rust network filter authorizes raw TCP and unmatched TLS against the original destination before TCP proxy can connect. Explicit SNI passthrough resolves the SNI, checks earlier profiles against the resolved address, and pins the authorized numeric target. Terminated non-HTTP traffic resolves the outer SNI, checks the complete TCP policy chain, and preserves that SNI for upstream TLS certificate validation. Porter validates and transfers the policy but does not evaluate TCP destinations; the gateway owns those decisions. Use matching Porter and gateway versions.

EPE evaluates each profile's HTTP rules followed by its `tcpRules`, then continues
to the next profile only if neither made a terminal decision. HTTP bypass/block
and TCP allow/deny end that chain; an empty or unmatched profile continues.
Earlier TCP restrictions are rechecked if a later rule changes the HTTP target.
EPE pins the authorized address for DFP. Platform address authorization still
applies, including to bypassed requests. TLS uses the SNI behavior above.

Deploy matching Agentiod and Porter versions: this prototype replaces inline
Workload policies with references and wraps Sandbox policies in SecurityProfile.
Older Porter versions cannot consume this delivery layout. The new Porter requires
an explicit Workload binding (which may be empty) and a complete profile for every
reference and selected Sandbox. Keep the matching native gateway/SNI module version.

Workload-name fallback resolves only the Sandbox with the authenticated Workload's namespace/name; a shared attester does not prove which differently named hosted Sandbox originated a request.

## Code organization

`config.rs` resolves CLI arguments and environment variables into a validated runtime configuration. `main.rs` initializes tracing and one Tokio runtime; `app.rs` assembles the services and supervises their named tasks, including signal handling and the five-second shutdown deadline. Business code receives configuration rather than reading environment variables.

`processor.rs` owns the ext-proc entry point, gateway Adapter dispatch, shared wire-field helpers, identity metadata encoding. `processor/agentio_egress.rs` handles CONNECT parsing, identity/SNI output and existing CONNECT metrics; `processor/agentgateway.rs` handles HTTP parsing, restored destination attributes and identity-only output. Each Adapter finishes input validation before resolution begins. Agentgateway rejects Sandbox identity both when requested in the input and when derived by an Authenticator.

`processor/resolve.rs` accepts identity evidence and an optional authorization target, returning immutable resolved views or a typed error. Its injected `identity::Authenticator` resolves connection evidence into a Workload identity and a Sandbox selection. `Instance` carries a trusted instance's WDS lookup key (resource name or alias), allowing non-Pod runtimes such as VMs. `Peer` retains the native IP/principal fallback, restricted to a non-hostNetwork Kubernetes Pod in the configured cluster and default network. Input `requested_sandbox_id` is an unverified request selection, unlike the TLS-authenticated certificate and principal. Native preserves that selection for binding validation; runtimes that authenticate a Sandbox directly derive its ID from trusted evidence. An empty output `sandbox_id` permits Workload-name discovery when Sandbox mode and the gateway's fallback are enabled. Authentication shares the original request deadline with discovery; denial or provider failure never falls back to native authentication. The resolver continues to own Workload/Sandbox binding checks, policy evaluation, snapshot capture and invalidation retries. It does not know the gateway type or ext-proc wire format; adapters encode results using the same captured views without additional discovery reads. `view.rs` projects discovery resources into cached views and response metadata.

`discovery.rs` owns demand subscriptions and cache state; `discovery/transport.rs` owns ADS connections, TLS/token loading and reconnects. `ResourceKind` identifies Workload, Sandbox and SecurityProfile resources while the state remains array-backed. Discovery uses the resolver's request deadline to classify canceled wait metrics.

Lifecycle and ADS connection events use structured tracing fields. Each ADS attempt has an `xds` span with its connection ID and address. Like gateway-agent, normal ADS EOF, cancellation and explicit `NO_ERROR` shutdowns are DEBUG; unexpected disconnects, NACKs and forced shutdowns are WARN. Abnormal GOAWAY reasons take precedence over accompanying EOF or transport-close text. An unclassified `BrokenPipe` or ADS deadline remains WARN. This classification only changes logging; reconnect, backoff, readiness and cache grace behavior are unchanged. Service failures are errors, and request rejection reasons are debug events. Certificate contents and tokens are never logged. The existing `AGENTIO_LOG_LEVEL` and `AGENTIO_LOG_FORMAT=text|json` settings remain the configuration interface.

Logging writes synchronously to stderr. Text output contains no ANSI color or style escape sequences.

`POST /logging` on port 9004 follows ztunnel's logging API. It accepts only loopback connections; invoke it from the gateway Pod. A request without parameters returns `current log level is <filter>`. `level` merges directives into the current configuration; `reset` restores the startup configuration before applying any supplied `level`. Its value is ignored, as in ztunnel. Invalid levels return 400 without changing the filter; non-POST methods return 405. Startup `AGENTIO_LOG_LEVEL` now uses ztunnel's target filter semantics: a bare level applies globally, and more specific module directives override it. The existing `none` startup alias for `off` remains supported.

```sh
curl -X POST http://127.0.0.1:9004/logging
curl -X POST 'http://127.0.0.1:9004/logging?level=agentio_porter::policy=debug'
curl -X POST 'http://127.0.0.1:9004/logging?reset&level=warn'
curl -X POST 'http://127.0.0.1:9004/logging?reset'
```

## Log format contract

`AGENTIO_LOG_FORMAT=json` emits one JSON object per line for operational logs. The envelope follows [ztunnel's Istio JSON format](https://github.com/openkruise/ztunnel/blob/f4e7257075c7eb4d1c45abb4b9a20e549516a6d3/src/telemetry.rs). `AGENTIO_LOG_FORMAT=text` remains the default human-readable tracing format, with the same event fields and span context; its layout is not a machine parsing contract. Both formats write synchronously to stderr and respect the same dynamic level filter.

| JSON field | Type | Meaning |
| --- | --- | --- |
| `time` | string | UTC RFC 3339 event timestamp |
| `level` | string | Lowercase `trace`, `debug`, `info`, `warn`, or `error` |
| `scope` | string | Full tracing target, e.g. `agentio_porter::discovery` |
| `message` | string | Human-readable description; wording is not a stable query key |
| `event` | string, when defined | Stable machine event identifier |
| `spans` | array, when present | Context from root to leaf as `{ "name": ..., "fields": {...} }`; includes the xDS connection ID and address |

Business fields live at the top level, use snake_case and preserve JSON numeric/boolean types. `time`, `level`, `scope`, and `spans` are reserved for the formatter. Span fields stay inside `spans`, so they do not overwrite event fields. Unlike ztunnel's dynamic top-level span keys, the array preserves nested spans with the same name. Standard tracing JSON span fields support subsequent `span.record` updates.

Operational events retain their descriptive `message` and diagnostic fields. Lifecycle events are INFO, expected ADS closures DEBUG, unexpected reconnect/NACK events WARN, service failures ERROR, and detailed cache/processing diagnostics DEBUG. Certificate contents and tokens must never be logged.

### Operational events and error handling

| Event | Level | Trigger and fields |
| --- | --- | --- |
| `log_level_changed` | INFO | A successful effective filter change. `previous_filter` and `current_filter` are canonical filter strings; `source_address` is the HTTP peer socket address; `reset` is a boolean indicating that startup defaults were used as the base. Reads, rejected requests and no-op updates emit no change event. |
| `porter_failed` | ERROR | A returned runtime/startup-service failure after logging initialization. `error` contains the full diagnostic chain, including the failing task when applicable. Porter exits with failure status. |

Filter updates merge atomically against the current configuration. The change event is emitted after the update and respects the new filter: for example, warn → info is visible, while info → warn normally suppresses this INFO event. `source_address` identifies the transport peer, not an authenticated human operator. This is an operational event, not an unfiltered administrative audit trail. The `/logging` HTTP behavior remains unchanged.

The process entry point reports the primary returned failure once, after bounded service shutdown. Additional failures encountered during shutdown are logged separately. Errors before logging is initialized (including invalid CLI/configuration) retain the CLI's stderr diagnostics. These, along with Rust panic-hook diagnostics, are outside the JSON tracing contract.

Startup configuration logs use numeric `request_timeout_seconds` and `cache_idle_ttl_seconds`, preserving fractional seconds. The forced-shutdown warning uses numeric `timeout_seconds`. These replace the former Debug strings in `request_timeout`, `cache_idle_ttl` and `timeout`. Existing diagnostic measurements retain their explicit units, such as `retry_ms` and `total_us`.

### Adding or extending a log event

- Give events intended for stable machine queries or auditing a constant, Porter-wide unique `event` name in snake_case. Keep the same meaning across module moves; do not embed workload names, policy names or other variable data in the identifier. Ordinary diagnostic events may use only `message`. Document a new machine event's trigger, required/optional fields, types and reason values alongside this contract.
- Use the module's default tracing target for operational logs. Use an explicit category target, such as `agentio_porter::policy`, when operators need to control that category independently. `scope` identifies the logging source/category; `event` identifies what occurred.
- Keep `message` readable. Use `reason` for a documented, event-specific machine reason and `error` for variable diagnostic text. Consumers must not parse `message` or `error` to classify decisions. Record only outcomes known at the emission point: a policy allow is not proof of a successful connection. Identity fields must distinguish verified identity from unverified claims when introducing events before identity validation.
- Record strings, bools, i64/u64 and finite f64 values directly. `%value` and `?value` produce text, even for numbers. The current visitor also represents i128/u128 through debug text; convert values that are known to fit, such as bounded retry milliseconds, to u64. Put units in numeric field names (`retry_ms`, `total_us`). Do not reuse formatter-reserved field names.
- Keep existing event identifiers, field meanings, types and reason values stable. Optional additive fields are allowed; incompatible semantics require a distinct event identifier and corresponding documentation. Omit unavailable optional fields and explain what their absence means; do not use fabricated values. Existing `sandbox_id=""` remains the explicit no-Sandbox convention.
- For a new machine event, test its actual emitted fields and important outcomes with the production JSON formatter, including absent optional fields. Reuse the existing formatter and span support rather than adding another logging abstraction.

For example, the existing operational reconnect warning needs no new event identifier: its message explains the failure, `error` provides diagnostic detail, `retry_ms` remains numeric, and the span identifies the ADS connection.

```json
{"time":"2026-10-20T10:20:30.123456Z","level":"warn","scope":"agentio_porter::discovery::transport","message":"ADS disconnected","error":"connection reset","retry_ms":100,"spans":[{"name":"xds","fields":{"connection_id":4,"address":"agentiod:15012"}}]}
```

This replaces the previous JSON layout: `timestamp` becomes `time`, uppercase `level` becomes lowercase, `target` becomes `scope`, and event `fields.*` move to the top level. The previous `span`/`spans` representations become a single `spans` array with explicit `name` and `fields`. Log collectors and queries must be updated together with this change; old and new fields are not emitted in parallel.

## Build and run

Rust 1.93+ and `protoc` with the standard protobuf include files are required (Debian: `protobuf-compiler libprotobuf-dev`). From the repository root:

```sh
cargo build --release --locked --manifest-path extensions/porter/Cargo.toml
cargo test --locked --manifest-path extensions/porter/Cargo.toml
cargo clippy --locked --manifest-path extensions/porter/Cargo.toml --all-targets -- -D warnings
docker build -f extensions/porter/docker/Dockerfile -t agentio-porter:dev .
```

Porter defaults to the available parallelism capped at 8 workers. Set `TOKIO_WORKER_THREADS` to override this count, including values above 8. ext_proc binds to localhost:9002, gRPC health to :9003, metrics to :9004. `AGENTIO_LOG_LEVEL` and `AGENTIO_LOG_FORMAT` configure text/JSON tracing. ADS trust roots and the projected token are reread when opening a new connection. The TLS server must present a leaf certificate; using a CA certificate as a server leaf is rejected.

Linux binaries use jemalloc. The Porter image sets `_RJEM_MALLOC_CONF=narenas:4,dirty_decay_ms:1000,muzzy_decay_ms:1000,background_thread:true` to reclaim unused memory after ADS cache resets. Override this variable in the container to tune reclamation. Other platforms use the system allocator. Size the container memory limit for the active cache and peak request load.

The Dockerfile builds for its target platform with the Rust image's toolchain. Multi-platform builds require the normal Docker buildx target-platform builder/emulation; there is no cross-linker configured by this crate.

## Behavior

Upgrade note: SNI rules now evaluate Workload before Sandbox. Configurations that relied on a matching Sandbox rule overriding a Workload rule change behavior; review overlapping rules before upgrading. For example, a Workload deny now takes precedence over a Sandbox passthrough for the same SNI.

- Parse Envoy's authenticated peer certificate instance extension (`1.3.6.1.4.1.57874.5.1`), using opaque registry + UID. TLS authentication of the peer remains Envoy's responsibility. Only an absent extension permits the existing physical-IP + principal fallback. Invalid/missing certified identities do not fall back.
- Resolve a Sandbox separately and require its attester Workload UID to match. Evaluate Workload SNI rules before Sandbox rules, preserving order within each source.
- Decode and validate discovered resources before publishing a delta atomically. Serialize each shared or inline connection policy once during discovery. CONNECT joins the cached JSON objects in binding order without rebuilding rule trees. Malformed resources and unsupported policy actions reject the entire update and preserve the last accepted state. Ambiguous aliases cannot resolve an identity; unregistered discovery types receive a NACK without terminating the stream or clearing accepted resources.
- Demand watches use the same `*` subscribe/unsubscribe initial handshake as the Go xDS client. Concurrent callers share a subscription generation. Deletion ends that generation; old canceled callers cannot release a newer subscription.
- One retained cache spans Workload and Sandbox. Idle TTL starts after the final caller finishes; in-flight entries are pinned. Both bounds at zero bypass the retention manager and keep xDS interests until server deletion or the disconnect grace ends; the managed-cache gauge is zero in this mode. Cache hits read current published values; updates do not extend idle TTL. Errors release the entry when its final caller finishes.
- Expiration uses one timer and LRU eviction only visits idle entries. Alias indexes update incrementally. A separate outbound stream drains changed subscriptions and the latest ACK/NACK per type, so outbound flow control cannot stop receiving/applying deltas. Resources are never dropped to coalesce ACKs.
- Disconnect immediately clears readiness and starts a fixed 5-second cache grace period. Cached Workload and Sandbox values may serve new CONNECT requests during that period; cold demands still wait within their own original 4-second total budget. Failed connection or RPC attempts do not restart the grace period. The expiry worker clears cached resources even without new traffic. Successful ADS RPC establishment clears the cache earlier; a TCP/TLS connection alone does not. The request body sends only active pending demands even before RPC establishment, never historical cached subscriptions or retained versions. Clear preserves active demand generations and terminal deletions; later requests rediscover idle resources on demand. CONNECT resolution spanning a clear discards previously resolved dependencies and retries under the same original deadline, so a previously acquired Workload cannot authorize a request using a stale binding. Resource-level xDS TTL is rejected; the cache's idle TTL is separate.

The xDS and ext_proc proto files are narrow wire projections. Workload, Sandbox and extension messages compile from this repository’s authoritative proto definitions. `tests/fixtures.json` retains 27 serialized Envoy requests and expected responses captured before removing the Go processor (updated to shared SecurityProfile resources, inline Sandbox profiles, numeric authorities, explicit empty TCP policies, JSON string connection policies, the `agentio.sandbox.id` filter-state key, and canonical Workload UIDs without label metadata); the tests consume these fixtures directly, without a Go Porter dependency. Update contract fixtures and semantic tests together when intentionally changing the protocol.

Extension type URLs use `agentio.extensions` without a version suffix. Agentiod, Porter and ztunnel must use this namespace together; proxies expecting `kruise.networking.extensions.v1` cannot interpret these extensions.

## Validation and measurement

The corpus covers 27 wire contract cases, including non-Kubernetes identity, certificate wrappers, malformed claims, IP/principal fallback, host-network rejection, Sandbox binding, empty policy and ignored claimed metadata. Unit tests cover generations, cancellation, incremental aliases, atomic rejection, expiration, pinned eviction, reconnect and bounded pending ACKs. Real TLS ADS tests verify the wire handshake, token authentication/reload, not-found, expiry-driven unsubscribe, responses above 4 MiB, and unknown-type NACKs followed by normal ACKs without reconnecting or dropping cached resources. A delayed reconnect handshake verifies that failed RPCs preserve the grace cache, initial requests contain only pending demands, and successful establishment clears historical values. Paused-clock tests cover the fixed 5-second deadline, cleanup without traffic, terminal deletion, and CONNECT dependency revalidation without extending its 4-second budget. The ADS receive limit matches Go xdsclient (2 GiB minus one byte), since a large batch of pending demands can return in one response.

Metrics are served at `:9004/metrics` (`--metrics-port`). CONNECT duration measures handler completion, excluding response transmission, first-message wait and tunnel lifetime. Use external-client latency for implementation comparisons. Cached policies retain typed rules and expand them into dynamic metadata only when producing a response.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `agentio_porter_connect_duration_seconds` | `protocol` | Valid CONNECT handler duration, including failed and canceled attempts |
| `agentio_porter_connect_requests_total` | `protocol`, `result` | Handler outcomes: `allowed`, `denied`, `error`, `canceled`; malformed CONNECT headers are excluded |
| `agentio_porter_demand_cache_entries` | — | Retained subscriptions across Workload and Sandbox, including pending lookups; zero when retention management is disabled |
| `agentio_porter_demand_cache_lookups_total` | `resource_type`, `result` | One observation per valid demand call: `hit` when a ready value is initially available, otherwise `miss`; a miss may share an existing pending subscription and does not necessarily issue another ADS request |
| `agentio_porter_demand_cache_evictions_total` | `resource_type`, `reason` | Idle subscription eviction by `idle_ttl` or `capacity`; TTL takes precedence if both apply. Server deletions and failed lookup cleanup are excluded |
| `agentio_xds_client_connected` | — | ADS stream open, not resource synchronization/readiness |
| `agentio_xds_client_reconnects_total` | — | ADS retry attempts, including failed attempts; excludes the initial attempt |
| `agentio_xds_client_nacks_total` | `resource_type` | Rejected ADS responses generating NACKs; counts rejections even if pending NACKs are coalesced before transmission; unsupported response types use `resource_type="unknown"` |
| `agentio_xds_client_demand_wait_duration_seconds` | `resource_type`, `result` | Calls that actually waited, across reconnects; results: `success`, `not_found`, `timeout`, `canceled`, `error` |
| `agentio_xds_client_demand_waiters` | `resource_type` | Concurrent waiting calls, including calls sharing a subscription |

`allowed` means a normal ext_proc response was produced; downstream SNI policy enforcement and tunnel establishment are outside this handler. `protocol` is `tcp`; `resource_type` is the full Workload/Sandbox/SecurityProfile TypeURL. No workload identities or user labels are metric dimensions. Labeled series appear on first use. Histograms expose `_bucket`, `_sum`, `_count` with finite boundaries 0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 4, 8 seconds. Cache lookup counters remain active with retention disabled because demand subscriptions still retain discovered resources. RSS and CPU should be collected by container monitoring; the production endpoint has no allocator diagnostics or forced-purge hooks.

Rust tracing provides lifecycle/discovery diagnostics. At debug level, discovery logs cache invalidation time and select/transform/publish/total durations for each accepted ADS response. Publication timing includes lock acquisition; timings exclude destruction of remaining locals after return. Use these logs in separate diagnostic runs because logging can affect performance.

Run the opt-in Rust local benchmark in release mode:

```sh
PORTER_BENCH_REQUESTS=8000 cargo test --release --locked \
  --manifest-path extensions/porter/Cargo.toml --test tcp_benchmark \
  -- --ignored --nocapture --test-threads=1
```

It measures cold handler calls using real loopback TLS ADS, hot handler calls,
and hot ext_proc gRPC at concurrency 1 and 16. Inputs contain 20 labels, eight
SNI rules and 0, 16, 128 or 1024 ordered TCP rules in a referenced SecurityProfile, with the last rule
allowing the target. The case names retain logical profile/rule counts for
comparison with the previous TrafficPolicy benchmark; TCP rules arrive in one
compiled profile chain. These are component timings, not full gateway throughput.

The TCP inventory now emits the actual number of referenced profiles for each
case. `PORTER_BENCH_SHARED=1` shares them across the generated Workloads; the
default uses distinct profiles per Workload. All cases retain eight SNI rules,
including `0x0`, which uses one SNI profile with an empty TCP policy. Historical
inline benchmark results predate this fixture change.

To compare full SecurityProfile JSON ingestion with the current SNI/TCP protobuf
projection, generate fixtures using the Go compiler and run the opt-in prototype:

```sh
go run extensions/porter/tests/sp_json_fixtures.go /tmp/porter-sp-fixtures.json
PORTER_SP_FIXTURES=/tmp/porter-sp-fixtures.json cargo test --release --locked \
  --manifest-path extensions/porter/Cargo.toml --test sp_json_benchmark \
  -- --ignored --nocapture --test-threads=1
```

The benchmark checks projection parity with Go, then compares direct typed JSON
deserialization (skipping HTTP action payloads), a full `serde_json::Value` tree,
and protobuf decoding. All paths use the existing TCP compiler. Hot measurements
cover cached TCP matching and SNI metadata generation. This is a benchmark-only
JSON projection for generated valid inputs, not a production SP validator or an
end-to-end xDS implementation.

To compare policy delivery/cache layouts without changing production xDS, run:

```sh
cargo test --release --locked --manifest-path extensions/porter/Cargo.toml \
  --test policy_delivery_benchmark delivery_semantics_self_check
PORTER_DELIVERY_CASE=shared-1k PORTER_DELIVERY_MODE=ref_unified_lookup \
PORTER_DELIVERY_MS=100 cargo test --release --locked \
  --manifest-path extensions/porter/Cargo.toml --test policy_delivery_benchmark \
  policy_delivery_benchmark -- --ignored --nocapture --test-threads=1
```

This prototype compares split/combined inline policies, per-profile inline
policies, and combined/split references with lookup or prebound caches. It uses
real Delta/Workload protobufs, the TCP compiler and SNI metadata projection;
it does not implement production subscriptions, identity checks or network RPCs.
Set `PORTER_DELIVERY_MEMORY=1` for initialization and process RSS sampling only.

The scale harness compares supplied Porter images with the same control plane, WDS clients, resource inventory, certificates and resource limits. The harness drives actual TLS ADS and ext_proc, not the full Envoy/EPE forwarding path. See the [reusable scale test framework](../../bench/porter/README.md) for build/run commands, scenarios, metrics and limitations.

Deployments declare a container port named `porter-metrics`. For Prometheus Operator, apply [the optional Porter PodMonitor](../../manifests/charts/agentio/addons/porter-podmonitor.yaml) and ensure your Prometheus instance selects it. Narrow its namespace and Pod selectors as needed. A separate Porter deployment can use the same named port. Existing gateway Prometheus annotations alone do not collect this endpoint.

Without Prometheus Operator, add a separate scrape job:

```yaml
- job_name: agentio-porter
  kubernetes_sd_configs:
    - role: pod
  relabel_configs:
    - source_labels: [__meta_kubernetes_pod_container_port_name]
      action: keep
      regex: porter-metrics
    - source_labels: [__meta_kubernetes_namespace]
      target_label: namespace
    - source_labels: [__meta_kubernetes_pod_name]
      target_label: pod
```

The Agentio Grafana dashboard includes CONNECT mean/P95/P99 duration, retained cache entries, ADS connection state, demand wait P95/P99 duration and current demand waiters.
