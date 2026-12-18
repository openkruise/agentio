# EPE (Egress Policy Enforcer)

## Provenance

EPE is Agentio's Envoy external processor for applying `SecurityProfile` and `GlobalSecurityProfile` rules to agent egress traffic. The deployed artifact is named `agentio-epe` (image, chart `epe.*` values, Kubernetes resources); the code lives under `extensions/epe/`.

The `tokenTransformation` action can fetch short-lived credentials from an external credential provider; the HTTP contract a provider must implement is documented in [docs/reference/credential-provider.md](../../docs/reference/credential-provider.md).

EPE resolves HTTP targets, evaluates ordered SecurityProfile HTTP/TCP rules, and selects a numeric upstream. EPE reads extension providers from AgentioConfig. The native gateway enforces `AgentioConfig.egressAuthorization` after EPE. EPE always connects to WDS for Workload SecurityProfile bindings; TrafficPolicy enforcement remains independent on the sandbox side. Its reusable Delta ADS client lives in [`pkg/xdsclient`](../../pkg/xdsclient). See [destination selection and gateway restrictions](../../docs/reference/epe-configuration.md#destination-selection-and-gateway-restrictions).

The [request pipeline](../../docs/design/epe-request-pipeline.md) binds policies, evaluates rules and finalizes forwarding before any request body callbacks. `egressauthz.Aggregate` resolves targets for ordered SecurityProfile TCP checkpoints and final authorization. Hostname lookup is IPv4-only. IPv4 and IPv6 literals and pinned addresses skip DNS. The request-bound authorizer filters candidates, and an empty subset or error stops forwarding. Selection is random within the surviving address family. Denial of a fixed target ends the request. Global CIDR checks run afterward in the gateway.

Native xDS watches start empty. Every identified request resolves its Workload through WDS and reads its ordered SecurityProfile references and metadata. `--security-profile-source=kubernetes` (default) loads profile bodies and Sandbox rules through the existing informers. With `--security-profile-source=xds`, EPE demands referenced profiles through Delta ADS; Sandbox inline profiles arrive atomically with their host binding in a Sandbox resource. The `agentio.security.SecurityProfile` envelope carries source `name`, `namespace`, `uid`, and `policy_json`; the subscription name is carried by the outer xDS resource. EPE takes the inline profile’s Sandbox identity from the enclosing `Sandbox.uid`. Sandbox lookup uses an explicit request Sandbox UID, or the Workload namespace/name when absent; it does not select an arbitrary Sandbox hosted by the Workload. The HTTP JSON contains only `rules`, `audit`, and unchanged `inputs`; typed SNI and TCP policies accompany the HTTP JSON in the same SecurityProfile, with legacy SNI projections also retained in Workload/Sandbox resources. EPE consumes the HTTP and TCP views and follows control-plane binding order without local selector matching. `/debug/profiles` is omitted in xDS mode. EPE validates and compiles candidates before acknowledging them. Accepted candidates feed the same KRT dependency collection as informer profiles. Separate stores consume its output: informer mode retains local selection and deletion grace; xDS mode retains demand leases and waits for admitted revisions without a selector index. ConfigMap inputs are resolved on collection updates and shared read-only by requests. Cache eviction removes the source and its derived profile. Missing references fail closed; an explicit empty list selects no administrator profiles. Porter supplies the canonical Workload UID, name and namespace without labels.

Before filters run, one `filter.RequestContext` retains caller data, the original request and a `PolicySnapshot`: compiled TrafficPolicy authorization, SecurityProfile execution units with their profile-scoped inputs, and the resolution's audit logger. These values remain fixed through request and response phases. `StreamRuntime` holds the changing upstream, response and observations. Configurations and maps are shared read-only; resources are not deep-copied.

Workload subscriptions, plus SecurityProfile and Sandbox subscriptions in xDS profile mode, share a demand cache: `--xds-cache-idle-ttl` defaults to `10m`, and `--xds-cache-max-entries` defaults to `0` (no entry-count limit). Zero disables the corresponding bound. Hot requests refresh idle time; control-plane updates do not. Concurrent requests share discovery, and subscriptions remain pinned while related policies are resolved. LRU/TTL eviction releases the subscription and its resource; the next request discovers it again. Resources, Workload metadata and compiled policy configurations are reused between updates.

After an ADS disconnect, previously resolved values remain usable for up to 5 seconds. Reconnects and partial synchronization do not extend that window. EPE does not replay idle subscriptions: accessing a retained value requests its refresh on the new stream, with concurrent requests sharing one subscription. Updates and explicit deletions take effect immediately. Unrefreshed values expire at the original deadline; cold lookups wait within the request deadline. This grace can delay policy changes during an outage by at most 5 seconds.

Every EPE deployment must supply `--xds-address` and ADS trust/token settings. Use the `epe` node type and a Pod-bound token whose workload principal is listed in `AgentioConfig.trustedEPEIdentities`. Set `--domain` to the Kubernetes cluster DNS suffix used in the default node ID; an explicit `--xds-node-id` overrides the full ID.

Set `--xds-cluster-id` to Agentiod's `--cluster-id` when it differs from the default `Kubernetes`. Native gateways supply the canonical Workload UID. For legacy gateways supplying only Pod name and namespace, EPE uses the registry's Pod-to-Workload UID mapping.

`AGENTIO_SANDBOX_MODE=false` (the default) disables Sandbox informer and xDS discovery, including implicit Pod namespace/name lookups. Workload SecurityProfile bindings remain active; explicit Sandbox identities are rejected. Set it to `true` to add Sandbox rules in either policy source mode. Helm propagates `sandbox.enabled` to managed EPE.

## OAuth protocol capability

`pkg/filters/oauth2` provides a policy-neutral filter for device authorization,
token exchange, and resource credential injection. It returns public device
session data and `unused` token placeholders to the workload, and obtains the
real bearer token from the credential service, optionally reusing a trusted-side
Resource cache for the lifetime explicitly granted by that service.
Application compatibility fields come from optional response extensions.

The OAuth filter requires an HTTPS request target. It rejects plaintext HTTP,
requests without a scheme, and CONNECT envelopes before credential lookup.
HTTPS proxy integrations must apply it to the decrypted inner HTTP request.
The trusted gateway/Envoy integration must verify the destination and validate
upstream TLS; the filter's scheme check does not perform those verifications.

Authorization is **per Sandbox**, scoped by the configured CredentialProvider
and trusted platform identity. The CLI-facing `unused` values are compatibility
placeholders; they do not identify or authenticate an individual CLI login.
Clients sharing a Sandbox/provider binding use its current authorized credential.
Clearing a CLI's local cache does not revoke the server-side authorization, and
replacing that authorization changes the credential used by existing clients,
subject to any service-granted cache lifetime described below.
Independent CLI sessions, CLI logout/revocation, and concurrent account isolation
within that binding are deferred pending coordinated client/Identity contracts.

The credential client caches successful `Ready` Resource results only when
Identity returns a positive `cacheExpiresInSeconds` and a known positive
`accessTokenExpiresInSeconds`. The effective TTL is the smaller of the two,
anchored before the RPC; cache hits do not restart it. Zero, absent, or negative
cache TTL disables caching, with no fallback. The current Identity device-session
contract returns `cacheExpiresInSeconds: 0`, so every matching business request
still makes one Identity credential lookup. Identity manages upstream token
refresh; a credential lookup does not necessarily refresh the upstream token.

This bounded in-memory cache stays in the trusted EPE process and is isolated by
provider configuration version, exact trusted caller token, CredentialProvider,
resource, and requested scope. Authorization and Token operations always call
Identity and invalidate the corresponding binding's Resource entries, including
other scope/caller variants. Expired credentials are not reused on errors.
With a positive TTL, changes made outside this client may remain unseen for that
TTL; Identity must choose it to reflect acceptable authorization-change latency.
Token remaining lifetime alone is not permission to cache.

The filter accepts its own `Config` payload and has no dependency on the SecurityProfile API. The adapter projects `tokenTransformation.type: OAuth2` into this payload; the production chain uses the default credential service connection. [Configure OAuth credential isolation](../../docs/tasks/broker-oauth-credentials.md) shows the public operation branches and a lark-cli policy. The existing Identity device-service client supports device authorization, device-code polling, and refresh-token/resource reads; other grants receive `unsupported_grant_type` without calling a device RPC. The protocol layer can recognize other grants, but their execution requires a credential-service implementation that supports them.

## Rule termination and forwarding

The internal `route` and `rewrite` filters return `Continue` on success.
This lets the same rule select a destination, inject credentials and rewrite
the request in that order. Today, `proxy` and `bypass` end the rule walk
while preserving pending mutations and request body checks.

The [proposed SecurityProfile mapping](../../docs/reference/security-profile.md#proposed-route-and-rewrite-behavior)
would make either action terminal at the **rule boundary** by projecting a
trailing `bypass`. Returning `Bypass` directly from `route` would skip credential
handling and `rewrite` in the same rule. The proposal would reject `route`
and `rewrite` in Sandbox annotations, as Agentio already does for `proxy`.

## Internal route filter

Supply `route` and `rewrite` independently or together in `filter.Project`.
Neither has a SecurityProfile mapping yet. `route` runs before credential
handling and selects the connection destination. It leaves the HTTP authority,
TLS identity, path and scheme unchanged.

For a single MCP gateway, the `route` payload can specify one endpoint.

```json
{"destinations":[{"host":"mcp.internal","port":8443}]}
```

For a model gateway, use both filters to distribute requests across two
backends that share one TLS identity. The keys below are filter names.

```json
{
  "route": {
    "destinations": [
      {"host":"a.internal","port":8443,"weight":80},
      {"host":"b.internal","port":9443,"weight":20}
    ]
  },
  "rewrite": {
    "authority":"llm.example.com",
    "path":{"prefix":{"match":"/","replacement":"/openai/"}}
  }
}
```

Each destination requires an exact DNS name or IP literal in `host` and a
`port` from 1 to 65535. Relative integer weights default to 1. A zero weight
disables a destination. At least one weight must be positive. EPE picks a
destination once per matched action at request headers. Later filters can
read `Stream.Route.Destination` and `Stream.Route.Weight`. The filter leaves
numeric address selection to the forwarding stage, including for IP literals.
For a DNS name, destination authorization considers
the selected host's IPv4 addresses and pins an allowed IP and port before
body inspection. A denial or resolution failure never switches backends.

A direct route takes precedence over the gateway's original endpoint and
any authority rewrite for the connection address. Multiple matching routes
must agree on the destination. A direct route conflicts with a forward
`proxy` selection. CONNECT requests receive 403.

## Internal request rewrite filter

The `rewrite` filter runs after credential handling and before proxy selection.

For an MCP service with a fixed gateway route, replace the entire path.

```json
{"authority":"mcp.example.com","path":{"value":"/services/github/mcp"}}
```

For a model gateway, keep the API version and endpoint in the path.
This maps `/v1/responses` to `/openai/v1/responses`.

```json
{"authority":"llm.example.com:8443","path":{"prefix":{"match":"/","replacement":"/openai/"}}}
```

To reorder path segments, use a regular expression. This maps
`/tenants/acme/mcp/github` to `/services/github/tenants/acme/mcp`.

```json
{
  "authority": "mcp.example.com",
  "path": {
    "regex": {
      "pattern": "/tenants/(?P<tenant>[^/]+)/mcp/(?P<service>[^/]+)",
      "replacement": "/services/${service}/tenants/${tenant}/mcp"
    }
  }
}
```

EPE compiles the pattern and checks capture references when loading the
configuration. The pattern must match the entire original path, even without
anchors. The replacement uses Go regexp syntax (`$1`, `$name`, `${name}`
and `$$` for a literal dollar). Use `${1}` before a literal suffix.

Set `authority`, `path`, or both. The native gateway uses the DNS name in
`authority` for upstream TLS identity. A host or port change discards the
endpoint selected for the original destination and preserves an explicit
`route` destination. Set exactly one of
`path.value`, `path.prefix` or `path.regex` when rewriting the path.
Each operation preserves the raw query. A case-sensitive prefix mismatch,
a regex mismatch, an invalid expanded path or a CONNECT request returns
403 without applying either change.

## Code layout

```text
extensions/epe/
├── cmd/
│   └── epe/                 # Process entrypoint, flags, Kubernetes clients,
│                            # health, admin, metrics, and TLS setup.
├── pkg/
│   ├── engine/              # RequestPipeline binds policies and finalizes forwarding.
│   │   │                    # Engine evaluates ordered rules, folds mutations and owns
│   │   │                    # phase budgets, filter metrics and body continuations.
│   │   │                    # Both are independent of the policy API and ext_proc protos.
│   │   └── filter/          # Filter contract: interface, actions, mutations,
│   │                        # registry, stream info, peer identity.
│   ├── extproc/             # The protocol edge: ext_proc stream handling, body
│   │   │                    # handling, and response translation.
│   │   └── attributes/      # Envoy attribute and filter-state extraction.
│   ├── filters/             # Concrete filters implementing the contract:
│   │   │                    # block, bypass, headermutation, mcpacl,
│   │   │                    # route, tokentransform, oauth2, rewrite, proxy.
│   │   └── tokentransform/
│   │       └── signers/     # Per-provider request re-signing; aliyun implements the
│   │                        # published ACS V3/ROA/RPC and OSS V4 signing specs.
│   ├── policy/              # The only subtree allowed to import the CRD API.
│   │   ├── securityprofile/ # Compiled profile model, rule binder, resolver,
│   │   │                    # and the policy-side audit stream logger.
│   │   ├── profilestore/    # KRT-backed SecurityProfile and GlobalSecurityProfile
│   │   │                    # watches and lock-free snapshots.
│   │   └── trafficpolicy/   # Resource-to-authorization conversion and resolver.
│   ├── store/              # Ordered aggregation of resource sources: Get/List/Fetch.
│   │   └── xds/            # Native xDS resources and on-demand retrieval.
│   ├── wiring/              # Composition root assembling the production filter
│   │                        # chain and loggers; hosts the arch guard tests.
│   ├── eval/                # CEL/template evaluation.
│   ├── inputs/              # Shared request evaluation scope.
│   ├── httpreq/             # Neutral HTTP request tuple.
│   ├── audit/               # Audit routing and CEL conditions, plus the shared
│   │   │                    # bounded async delivery primitive.
│   │   ├── accesslog/       # Per-request audit log entries.
│   │   └── sinks/webhook/   # Audit webhook rendering and delivery.
│   ├── credential/          # Credential-provider client and token caches.
│   ├── certs/               # Serving certificate providers and SPIFFE-aware TLS validation.
│   ├── admin/               # Admin and profile-debug HTTP endpoints.
│   ├── server/              # ext_proc gRPC server construction.
│   ├── metrics/             # Process-wide Prometheus registry.
│   ├── labels/              # Label key/value pair parsing.
│   ├── logging/             # Log verbosity level constants.
│   ├── runnable/            # Long-running component contract and gRPC/HTTP adapters.
│   └── testing/
│       ├── enginetest/      # Policy-neutral in-process harness with a fake Envoy
│       │                    # stream, audit receiver, and metric probes.
│       └── securityprofile/ # SecurityProfile YAML fixtures and full-chain scenarios.
└── docker/                  # Runtime container image definition.
```

## Build and test

From the Agentio repository root:

```bash
make test.epe
make build.epe
```

The container image is `agentio-epe`, defined by
`extensions/epe/docker/Dockerfile`. Build it from the repository root:

```bash
docker build -f extensions/epe/docker/Dockerfile -t agentio-epe:dev .
```

The image workflow builds `linux/amd64` and `linux/arm64` directly from this
root Go module. Releases publish `agentio-epe` and `agentiod` from the same
commit with the same product tag.

The repository-level test suites can be run with:

```bash
make test
```

The current Kubernetes E2E framework does not deploy the real EPE image. The
imported unit, filter-scenario, policy-scenario, and gRPC assembly tests are the
behavioral parity gate; a real-image KinD scenario remains a documented gap.

### Test layers

Tests are layered by the contract they guard; each behavior is asserted at exactly one layer.

| Layer | Lives in | Guards |
| --- | --- | --- |
| Unit | each package's `_test.go` | single-package semantics (parsing, matching, signing) |
| Conformance | `pkg/wiring/conformance_test.go` | the `filter.Definition` contract, auto-applied to every filter in the production chain; a new filter must add its `minimalPayloads` entry or the suite fails by name |
| Filter scenario | `<filter>/scenario_test.go` via `enginetest.NewSingleFilter` | the filter's engine/wire interaction (phases, mutations, failure routing) driven by the filter's **own** payload schema — never a CRD, never importing `pkg/policy` |
| Policy scenario | `pkg/testing/securityprofile` | the only package combining CRD → store → resolver → engine → wire: CRD-to-payload translation, cross-filter composition (ordering, terminal actions), and the failure semantics (compile-time errors reject a version with last-known-good retention; runtime errors resolve through each action's failure policy) |
| Repository E2E | `test/e2e` | Kubernetes framework and chart integration outside the EPE process |

Filter scenarios cover individual behaviors. The policy layer checks the CRD wiring with one representative case. Both `passthrough` and `bypassed` leave the message unchanged. Check [outcome reasons](../../docs/design/epe-audit-delivery.md#outcome-reasons) to distinguish unmatched requests, filter failures, and explicit bypasses.

The `enginetest` harness drives the real `extproc.Server.Process` loop over a fake Envoy stream (`pkg/testing/enginetest/doc.go`). The boundaries it names as out-of-scope — Envoy-authenticated attributes, egress TLS termination, apiserver/CRD deployment consistency, krt watch propagation, cross-pod webhook delivery — have no KinD coverage today.

## Contributor guide

Keep the policy boundary intact: `pkg/policy/` owns the SecurityProfile CRD API. The architecture guard permits only two narrow exceptions: `pkg/admin/` renders CRD-typed debug views, and `pkg/testing/securityprofile/` owns CRD fixtures and scenarios. `pkg/extproc/` translates the external-processing protocol; `pkg/engine/` and `pkg/filters/` remain policy- and ext_proc-proto-free. `pkg/wiring/` is the composition root and its architecture guards enforce these rules.

To add an action/filter, define its schema and descriptor under `pkg/filters/`, register it in `pkg/wiring/`, and map the CRD action to the filter payload in `pkg/policy/securityprofile/payloads.go`. Add the action's CRD/API schema upstream rather than hand-editing generated CRDs. Update `pkg/wiring/arch_guard_test.go` when a new filter needs a source-directory mapping. Test per the layers above: unit tests, a `minimalPayloads` entry for the conformance suite, a filter scenario when the filter touches body/response phases, wire mutations, failure branching, or external IO, and one CRD golden path under `pkg/testing/securityprofile`.

Use focused checks while iterating:

```bash
go test ./extensions/epe/pkg/filters/<filter>/...
go test ./extensions/epe/pkg/policy/securityprofile/...
go test ./extensions/epe/pkg/wiring/...
go test ./extensions/epe/pkg/testing/enginetest/... ./extensions/epe/pkg/testing/securityprofile/...
```

The `enginetest` package provides the policy-neutral scenario harness; write SecurityProfile YAML fixtures and full-chain scenarios under `pkg/testing/securityprofile`. The current `test/e2e` suite does not deploy `agentio-epe`. Treat the Envoy-authenticated attributes, gateway TLS termination, Kubernetes watch/deployment propagation, and cross-Pod webhook delivery as KinD coverage gaps.
