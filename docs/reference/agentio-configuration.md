# Agentio configuration

Agentio extends the [Istio configuration model](https://istio.io/latest/docs/reference/config/) with controller configuration for egress routing, external policy processing, egress gateways, TLS termination, and connection controls. This page describes the Agentio-specific configuration stored in Kubernetes ConfigMaps.

A **Sandbox** is an OpenKruise Sandbox workload, the unit of identity and policy subject in Agentio.

## Configuration sources and precedence

Agentio builds the effective configuration in the mesh root namespace, which is `agentio-system` in the standard chart installation. Each ConfigMap stores YAML in `data.config`.

The sources are applied in this order:

| Priority | Source | Purpose |
| --- | --- | --- |
| 1 | `agentio-config` | Contains chart-generated defaults plus the raw configuration under `agentiod.config.values`. |
| 2 | `agentio-config-primary` | Optionally overrides the base configuration. |

Agentiod and EPE watch both ConfigMaps. Agentiod distributes gateway and routing updates, and EPE applies extension provider updates. If a layer cannot be parsed or validated, the affected component logs a warning and retains its last successfully applied configuration.

Unknown fields are ignored with a warning listing their full paths, except inside ext_proc `authentication`, where unknown fields reject the update. Known fields still undergo type and semantic validation. Invalid enum names, duplicate YAML keys, and conflicting oneof members reject the update. Before any valid configuration has been loaded, rejection uses the startup defaults. Retained configuration does not survive a process restart.

## Merge behavior

Configuration is merged by protobuf field semantics:

- A top-level field omitted by a higher-priority layer preserves the lower-priority value.
- A message field present in a higher-priority layer replaces that entire message. Include every nested field that must remain set.
- A repeated field present in a higher-priority layer replaces the entire lower-priority list by default.
- A non-empty `extensionProviders` list merges by provider name. A matching name replaces the whole provider and an explicit empty list clears the inherited providers.
- An empty document or `{}` preserves the lower-priority configuration.

For example, this primary layer replaces the complete `sandboxExtProc` message. It changes `service` and resets the lower layer's `port` and processing options:

```yaml
sandboxExtProc:
  service: primary-extension.agentio-system.svc.cluster.local
```

To preserve the port, repeat it explicitly:

```yaml
sandboxExtProc:
  service: primary-extension.agentio-system.svc.cluster.local
  port: 9002
```

The Helm-only merge happens earlier: `.Values.agentiod.config.values` is merged over the chart-generated base document, with maps deep-merged and lists replaced. The resulting YAML becomes `agentio-config`; runtime precedence between the base and primary ConfigMaps then follows the rules above.

## Global HTTP content auditing

Set `bodyProcessing.filterChains` in the effective configuration to audit LLM traffic on native egress gateways. At request headers the Rust module selects the first matching chain by host, path and Filter State. Each audit template selects the request, response and gateway fields for one JSON line per downstream HTTP stream. The chain shares one LLM parser for each direction whose body events are needed. Field size limits apply independently.

Adding or removing the `bodyProcessing` field installs or removes the filter and audit logger through LDS. With the field present, rule changes update only ECDS. Set `bodyProcessing: {}` or `bodyProcessing: {filterChains: []}` to pause auditing and keep the gateway ready for rule updates. Existing streams retain the rules they started with. The gateway rejects invalid audit rules before updating its ECDS cache. Listener updates continue using the last accepted rules. For the initial rollout, deploy a gateway image containing `/usr/local/lib/libenvoy_agentio_body_processing.so` before installing the control plane that references it. See the [configuration example and matching semantics](../../extensions/envoy/body_processing/README.md#configuration).

## Configure the Helm-managed base

Use the chart's task-oriented values for common settings and `agentiod.config.values` for the raw configuration API:

```yaml
agentiod:
  config:
    values:
      egressPolicies:
        - namespaces:
            - agent-demo
          matchHosts:
            - api.example.com
          policy: GATEWAY
          gateway:
            service: agentio-egress.agentio-system.svc.cluster.local
        - namespaces:
            - agent-demo
          policy: PASSTHROUGH
      egressGateways:
        - name: agentio-egress
          namespace: agentio-system
          tcp:
            idleTimeout: 30m
```

Render the generated base before applying it:

```console
$ helm template agentio ./manifests/charts/agentio \
    --namespace agentio-system \
    --values values.yaml \
  | sed -n '/name: agentio-config$/,/^---$/p'
```

## Configure the primary override

Create `agentio-config-primary` only when another deployment or operations layer must override the Helm-managed base. Keep the complete value of every message or repeated field that the primary layer owns:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: agentio-config-primary
  namespace: agentio-system
data:
  config: |
    egressPolicies:
    - namespaces:
      - agent-demo
      matchHosts:
      - api.example.com
      policy: GATEWAY
      gateway:
        service: primary-egress.agentio-system.svc.cluster.local
    - namespaces:
      - agent-demo
      policy: PASSTHROUGH
```

In this example the primary `egressPolicies` list replaces the complete list generated by Helm. Editing only `agentio-config` will not change the effective route while this primary list exists.

## Top-level fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `sandboxExtProc` | `ExtProcProvider` | Unset | Global external-processing provider used by egress gateways unless a gateway supplies an override. |
| `additionalExtProcs` | `ExtProcProvider[]` | Empty | Ordered processors appended after the effective sandbox provider. Disabled when that provider is absent or explicitly disabled. |
| `egressPolicies` | `EgressPolicy[]` | Empty | Ordered egress routing rules. The first matching policy is applied. |
| `egressAuthorization` | `EgressAuthorization` | Built-in destination restrictions | Additional denied destination CIDRs for all native Envoy egress gateways, independently of EPE. |
| [`protectedBackends`](#protected-backends) | `ProtectedBackend[]` | Helm-managed Services | Deny all TCP ports on selected Service ClusterIPs and backend addresses through a shared xDS SecurityProfile. |
| `sandboxIgnoredLabels` | `string[]` | Built-in list | Label names or path-style patterns removed from Sandbox workload metadata to reduce configuration size. |
| `egressGateways` | `EgressGateway[]` | Empty | Per-gateway HTTP, TCP, TLS, external processing, and CONNECT limit settings. |
| `trustedEPEIdentities` | `string[]` | Empty; Helm adds the managed EPE identity | Exact SPIFFE identities authorized for EPE Workload and TrafficPolicy discovery. Empty disables EPE access. |
| `extensionProviders` | `ExtensionProvider[]` | EPE environment defaults | Named HTTP callout and credential services used by EPE. |
| `defaultProviders` | `DefaultExtensionProviders` | EPE environment defaults | Default credential provider selection. See [extension providers](epe-configuration.md#extension-providers). |

## Protected backends

Set `protectedBackends` in ConfigMap `data.config` or under Helm's `agentiod.config.values`. Each entry requires `kind: Service`, `namespace`, and `name`. List each Service once. Agentiod watches the referenced Services and their EndpointSlices across namespaces, including headless Services and Services without selectors.

The chart includes Agentiod, its optional policy pool and CRL Service, and managed EPE. The following example assumes managed EPE and CRL are enabled, the policy pool is disabled, and all Services use their default names.

```yaml
protectedBackends:
  - kind: Service
    namespace: agentio-system
    name: agentiod
  - kind: Service
    namespace: agentio-system
    name: agentiod-crl
    allowPorts: [80]
  - kind: Service
    namespace: agentio-system
    name: agentio-epe
```

**An explicit list replaces the entire inherited list.** Include the managed Services you want to keep when adding another backend. Setting `protectedBackends: []` clears all rules in the shared system profile and keeps its Workload binding.

The optional `allowPorts` list grants access to declared TCP Service ports on ClusterIPs only. These exceptions take precedence over user policies. The shared profile denies every TCP port on backend IPs, including ports the Service does not expose. See [evaluation order and scope](security-profile.md#built-in-protection-for-managed-services).

## Egress authorization

Use `egressAuthorization.deniedCIDRs` to prevent native gateways from connecting to selected destination networks. Put this fragment in ConfigMap `data.config`, or under `agentiod.config.values` when using Helm:

```yaml
egressAuthorization:
  deniedCIDRs:
    - 192.0.2.0/24
```

This applies to all native gateways, including gateways with EPE disabled. TCP and HTTP forwarding check the destination selected for the actual upstream connection, including ServiceEntry and EPE-selected targets. The outer TCP CONNECT tunnel does not reject its original destination before target selection; an allowed final target can differ from the original address. A matching `tcpPassthrough` entry or an EPE allow decision cannot override a denial of the final target. Application-level CONNECT checks the actual proxy address in the Rust HTTP module: plaintext uses the original address, and HTTPS resolves the outer SNI unless a ServiceEntry endpoint is fixed. Both forward through `ORIGINAL_DST`. Destinations reached by the external proxy are outside this check. Internal connections to Porter, EPE, and the control plane are excluded.

Loopback (`127.0.0.0/8`, `::1/128`), IPv4 “this network” (`0.0.0.0/8`), IPv6 unspecified (`::/128`), and link-local (`169.254.0.0/16`, `fe80::/10`) destinations are always denied, including equivalent IPv4-mapped IPv6 addresses. This also applies to original TCP traffic that does not use DNS. The gateway also always denies Alibaba Cloud ECS metadata (`100.100.100.200`), GCE and GKE metadata (`fd20:ce::254`, `fd20:ce::252`), EC2 metadata (`fd00:ec2::254`), and EKS Pod Identity (`fd00:ec2::23`).

The gateway also denies the [well-known NAT64 forms](../design/egress-gateway-protocol-and-dfp.md) of these built-in IPv4 destinations under `64:ff9b::/96`. Other private service addresses remain allowed unless listed.

Entries must be IPv4 or IPv6 CIDRs; use `/32` or `/128` for one address. Hostnames, bare IPs, scoped IPv6 addresses, and IPv4-mapped IPv6 CIDRs are invalid. An omitted or null block inherits the lower layer; a supplied block replaces inherited user entries. `egressAuthorization: {deniedCIDRs: []}` clears user entries while retaining built-ins. Invalid updates retain the last valid AgentioConfig.

Custom EnvoyFilter patches must preserve the destination checks, including the HTTP RBAC filter for plaintext application-level CONNECT.

Updates are distributed through xDS without restarting the gateway and take effect after it accepts the new resources. Existing connections are not forcibly closed. DNS answers remain cached; each new TCP connection or HTTP request checks them against its accepted destination restrictions. Changing the denied list does not create a new DNS cache.

The gateway checks EPE-selected endpoints after SecurityProfile evaluation. A denied endpoint ends the request. Independent EPE deployments enforce platform CIDRs in their forwarding proxy.

All Agentio egress gateways enforce the built-in restrictions. See [destination restrictions](../design/egress-gateway-protocol-and-dfp.md#destination-restrictions) for DNS behavior.

## Trusted EPE identities

Register every EPE discovery client in the effective configuration. EPE always requires workload discovery access to resolve Workload SecurityProfile references, including when TrafficPolicy authorization is disabled:

```yaml
trustedEPEIdentities:
  - spiffe://cluster.local/ns/agentio-system/sa/agentio-epe
  - spiffe://cluster.local/ns/custom-system/sa/custom-ext-proc
```

The trust domain must match the client's verified workload principal. `agentiod` validates a Pod-bound ServiceAccount token using the configured Kubernetes workload authenticator (`local` by default) and checks its active Pod binding before matching the workload principal exactly against this list. The client must also present the EPE node type. Node metadata cannot declare a trusted identity, and wildcards are not supported. Authorized EPE clients can discover Workloads and TrafficPolicies, not gateway configuration or secrets.

Helm adds the managed EPE's identity using `global.trustDomain`, the release namespace, and `epe.serviceAccount.name`. For external EPE deployments, configure `agentiod.config.values.trustedEPEIdentities` explicitly. A supplied list replaces the generated list, so include every EPE identity that should retain access. Set `trustedEPEIdentities: []` to disable access.

Updates apply to newly established discovery streams without restarting `agentiod`. Removing an identity does not immediately terminate an existing stream; it is checked again when the client reconnects.

## Egress policies

Agentio evaluates `egressPolicies` in document order. Put specific rules first and a broad `PASSTHROUGH` or `GATEWAY` fallback last. Use TrafficPolicy for access control.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `namespaces` | `string[]` | Empty | Source workload namespaces. Empty matches every namespace. |
| `matchHosts` | `string[]` | Empty | Destination hostnames with relatively stable IPs. The control plane adds resolved addresses to the CIDR match. The [policy DNS settings](../design/fqdn-resolution-and-cache.md) default to a 30s minimum lifetime and 10s of grace. |
| `matchCidrs` | `string[]` | Empty | Destination CIDRs. Empty matches every destination address. |
| `matchPorts` | `string[]` | Empty | Decimal destination ports such as `"443"`. Empty matches every port. CIDR/host and port conditions must both match when both are set. |
| `policy` | Enum | `PASSTHROUGH` | `PASSTHROUGH` connects directly and `GATEWAY` forwards to `gateway`. Legacy `DENY` is not supported by native Sandbox routing; migrate rejection rules to TrafficPolicy. |
| `gateway.service` | String | Empty | Fully qualified or resolvable Service name of the egress gateway used by a `GATEWAY` action. |
| `gateway.port` | Integer | `0` | Gateway target port. Set it explicitly when the target does not use the data plane's standard gateway port. |

Example with a gateway route and passthrough fallback:

```yaml
egressPolicies:
  - namespaces: [agent-demo]
    matchHosts: [api.example.com]
    matchPorts: ["443"]
    policy: GATEWAY
    gateway:
      service: agentio-egress.agentio-system.svc.cluster.local
      port: 15008
  - namespaces: [agent-demo]
    policy: PASSTHROUGH
```

To reject a destination, create a separate TrafficPolicy in the source workload namespace. This policy applies to all workloads in `agent-demo`; add a selector to narrow its scope. The final allow rule preserves access to other destinations.

```yaml
apiVersion: agents.kruise.io/v1alpha1
kind: TrafficPolicy
metadata:
  name: reject-blocked-host
  namespace: agent-demo
spec:
  selector: {}
  egress:
    rules:
      - action: reject
        to:
          - fqdn: blocked.example.com
      - action: allow
        to:
          - cidr: 0.0.0.0/0
```

Legacy egress DENY may combine ordering with routing decisions. Review the effective access-control behavior when migrating overlapping rules; replacing an action without considering precedence is not a general translation.

## External processing provider

An `ExtProcProvider` can be set globally at `sandboxExtProc`, in `additionalExtProcs`, or per gateway at `egressGateways[].extProc`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | String | Empty | Required, unique DNS label for each additional processor; ignored for the primary provider. Identifies filters, clusters, and statistics independently of list position. |
| `service` | String | Empty | DNS hostname or address of the gRPC processor. Used when `serviceRef` is absent. Additional processors require `service` or `serviceRef`. |
| `serviceRef` | Service reference | Unset | Kubernetes Service identified by required `namespace` and `name`. Takes precedence over `service` and selects endpoint discovery. |
| `port` | Integer | `9002` | Service port. With `serviceRef`, mapped to the Service's actual endpoint port. |
| `request.headerMode` | Enum | `SEND` | `DEFAULT`, `SEND`, or `SKIP` for request headers. `DEFAULT` uses Agentio's request default. |
| `request.attributes` | `string[]` | Empty | Envoy attributes included with request processing messages. |
| `response.headerMode` | Enum | `SKIP` | `DEFAULT`, `SEND`, or `SKIP` for response headers. `DEFAULT` uses Agentio's response default. |
| `response.attributes` | `string[]` | Empty | Envoy attributes included with response processing messages. |
| `failureModeAllow` | Boolean | `false` | Continue traffic when the processor is unavailable or returns an error. When `false`, processor failures fail closed. |
| `messageTimeout` | String | `200ms` | Timeout for each processing message, expressed as a Go duration string. |
| `tls.mode` | Enum | `DISABLE` | `DISABLE` uses plaintext. `SIMPLE` verifies the processor without a client certificate. `MUTUAL` uses Kubernetes certificate references when configured and the gateway workload identity and trust bundle otherwise. |
| `authentication.bearerToken.secretRef` | Secret key reference | Unset | Required `name` and `key` select a token in Agentiod's root namespace. Supported with all TLS modes. |
| `clusterSettings.http.maxConcurrentStreams` | Integer | `1024` (Envoy default) | Maximum concurrent HTTP/2 streams per upstream connection. Agentio leaves the field unset when configured as `0`. |
| `clusterSettings.http.maxRequestsPerConnection` | Integer | `0` | Maximum requests before closing an upstream connection. `0` means unlimited. |

If an egress gateway has no `extProc` field, it inherits `sandboxExtProc`. A gateway-level provider replaces the global provider. A gateway-level `extProc: {}` has neither `service` nor `serviceRef` and disables external processing for that gateway.

Use `serviceRef` for a Kubernetes Service whose Pod endpoints should be pushed to gateways:

```yaml
sandboxExtProc:
  service: agentio-epe.agentio-system.svc.cluster.local
  serviceRef:
    namespace: agentio-system
    name: agentio-epe
  port: 9002
```

The reference always identifies a Service, including a headless Service. `service` and `serviceRef` may coexist during migration: controllers that support `serviceRef` use endpoint discovery, while older controllers ignore the unknown reference and use `service`. TLS and HTTP/2 settings apply to both discovery methods.

The chart generates `sandboxExtProc` automatically when `epe.mode` is `managed` or `external`. Its generated `messageTimeout` is `5s`, rather than the raw API default of `200ms`; set `epe.messageTimeout` or use `agentiod.config.values.sandboxExtProc` to override it.

Managed mode generates both `service` and `serviceRef`, using the actual EPE Service name and release namespace. External mode defaults to DNS; set `agentiod.config.values.sandboxExtProc.serviceRef` to reference an external processor's Kubernetes Service. To force DNS in managed mode, explicitly set `agentiod.config.values.sandboxExtProc.serviceRef: null`; changing `service` alone does not override a generated reference.

See [EPE configuration](epe-configuration.md) for the deployed EPE service, listeners, Helm values, and process settings.

### Use a dedicated client certificate

For an external processor that expects a dedicated TLS client identity, set `tls.mode: MUTUAL` with Kubernetes certificate references in AgentioConfig. Reference a Secret containing `tls.crt` and `tls.key` through `clientCertificate.secretRef`. Put the processor's CA bundle under `ca.crt` and select it through either `trustBundle.configMapRef` or `trustBundle.secretRef`.

Each reference accepts a `namespace`. Omission uses agentiod's root namespace, normally `agentio-system`. To reference a Secret in another namespace, set `AGENTIO_SCOPED_SECRETS=false` and grant the agentiod ServiceAccount cluster-wide Secret list/watch access. See [Shared Secret informer](agentiod-environment-variables.md#shared-secret-informer).

Set the following in ConfigMap `data.config` or under Helm `agentiod.config.values`. Additional processors require an active primary processor. To use the chart-managed EPE as the primary processor, set `epe.mode: managed` in Helm values.

```yaml
additionalExtProcs:
- name: external-policy
  service: processor.example.com
  port: 443
  tls:
    mode: MUTUAL
    serverName: processor.example.com
    clientCertificate:
      secretRef:
        name: processor-client
    trustBundle:
      configMapRef:
        name: processor-ca
        namespace: security-system
```

`serverName` sets the DNS identity to verify, TLS SNI, and gRPC authority. For a processor with a SPIFFE certificate, use `serverSpiffeIDs` in place of `serverName`. Mutual TLS using the gateway workload identity still uses `peerSpiffeIDs`. The processor must trust the CA that issued the gateway's client certificate. Mutual TLS uses TLS 1.3 with HTTP/2.

When gateways need separate identities, set `tls.gatewayClientCertificateSecretRefs`. Each key is the gateway's verified `namespace/ServiceAccount` and each value accepts a `name` and optional `namespace`, for example `demo/egress: {name: demo-egress-client, namespace: security-system}`. Matching entries take precedence over `clientCertificate.secretRef`. Omit the default reference to require an explicit identity for every gateway using this processor.

Agentiod watches the referenced objects and sends updates through SDS to the matching Envoy gateways. New handshakes use the updated material. If the selected client Secret or CA bundle is missing or invalid, the processor becomes unavailable on the affected gateway and `failureModeAllow` controls request handling. Configure these references in the central AgentioConfig, including for gateways created through the Gateway API.

For a Go processor that shares the gateway's workload CA, follow the [automatic certificate renewal and mTLS example](../development/additional-ext-proc-server.md#workload-mtls-with-automatic-certificate-renewal) to request a ServiceAccount certificate from Agentiod and verify the gateway's SPIFFE ID.

### Authenticate the Envoy gateway with a bearer token

The [Go processor example](../development/additional-ext-proc-server.md) shows how to verify the token, read the Sandbox ID and inspect HTTP request and response headers.

> **Warning** — Omitting `tls` or setting `tls.mode: DISABLE` sends the token in plaintext
> over HTTP/2. Anyone who captures it can reuse it. Use `SIMPLE` or `MUTUAL`
> to protect the token in transit.

Create an Opaque Secret named `scanner-credentials` in Agentiod's root namespace.
Store only the raw token under `token`. Omit the `Bearer` prefix, the space
after it and any trailing newline. Give the processor the same token through
your secret management system.

Configure the provider in the central AgentioConfig. This example assumes an
active primary processor and a ConfigMap named `scanner-ca` containing the
server CA in `ca.crt` in Agentiod's root namespace.

```yaml
additionalExtProcs:
  - name: scanner
    service: scanner.example.com
    port: 443
    failureModeAllow: false
    tls:
      mode: SIMPLE
      serverName: scanner.example.com
      trustBundle:
        configMapRef:
          name: scanner-ca
    authentication:
      bearerToken:
        secretRef:
          name: scanner-credentials
          key: token
```

For a DNS endpoint trusted by the gateway's upstream CA bundle, `tls: {mode: SIMPLE}`
uses `service` for SNI, gRPC authority and exact DNS SAN verification. For
`serviceRef` or an IP endpoint, specify `serverName` explicitly. SPIFFE
verification requires `serverSpiffeIDs` and an explicit trust bundle.
With `SIMPLE` or `MUTUAL`, the processor must support TLS 1.3 and HTTP/2.

The same authentication settings apply to `sandboxExtProc` and
`egressGateways[].extProc`. Gateway API `parametersRef` cannot select a Secret.
Upgrade Agentiod and Envoy gateways before enabling authentication. Older
controllers may ignore the authentication field.

Agentiod reads the Secret and distributes the token through SDS. The Envoy
credential injector sets `authorization: Bearer <token>` on new gRPC streams
to this processor only. Validate the incoming gRPC metadata before processing
messages and reject missing or invalid tokens with `UNAUTHENTICATED`.
Headers inside `ProcessingRequest` belong to the original business request.

To rotate, let the processor accept both tokens, update the Secret, verify
new calls, then retire the old token. Existing streams retain their initial
metadata. A missing Secret, missing key or malformed token makes the processor
unavailable. Keep `failureModeAllow: false` when failed checks must block traffic.

## Additional external processors

Configure trusted processors after the default EPE without replacing it:

```yaml
additionalExtProcs:
- name: policy
  service: policy.extensions.svc.cluster.local
  port: 9002
  messageTimeout: 200ms
  failureModeAllow: false
- name: transform
  service: transform.extensions.svc.cluster.local
  port: 9002
  response:
    headerMode: SEND
```

Requests run through the effective primary provider, then each additional processor in order. Responses run in reverse order. The list applies to inspected HTTP, including HTTP after gateway TLS termination; it does not apply to CONNECT setup, raw TCP, or TLS passthrough. A gateway-level primary override still uses the global list; `extProc: {}` disables the entire chain for that gateway. With no effective primary provider, additional processors are inactive.

Each entry reuses the provider's timeout, failure mode, TLS, connection pool, and processing attributes. Names must be unique lowercase DNS labels (up to 63 characters). Each entry requires `service` or `serviceRef`. Ports are 1–65535 (`0` selects 9002), and an explicit message timeout must be positive. Changing the order, endpoints, or options updates the gateway configuration without restarting gateway Pods. Supplying `additionalExtProcs: []` removes the list. An omitted or null list preserves the lower configuration layer.

The gateway skips trailers by default. An ext proc server that needs trailers can request them with `mode_override`.

Additional processors see mutations already committed by EPE, including any injected credentials, and may modify that request further. Their decisions do not re-enter EPE policy evaluation. Only grant this capability to trusted services.

For configuration and verification examples, including HTTPS with SNI traffic policy enabled, see [Configure additional external processors](../tasks/configure-additional-ext-procs.md). For a runnable Go service, see [Develop an additional external processor](../development/additional-ext-proc-server.md). For help choosing an integration, see [Egress gateway extensions](../concepts/egress-gateway-extensions.md).

## Egress gateway settings

Each entry in `egressGateways` matches a running gateway by verified workload identity: `name` must equal its ServiceAccount name and `namespace` must match exactly. The same rule applies to gateways registered through Gateway API. Pod-bound token and active-Pod checks still apply.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | String | Empty | Gateway name and expected ServiceAccount name. |
| `namespace` | String | Empty | Namespace of the gateway workload. Gateways may run outside `agentio-system`. |
| `tlsTermination.includeHosts` | `string[]` | Empty | SNI host patterns selected for TLS termination when SNI traffic policy is disabled. Wildcards such as `*.example.com` are supported. Gateway identity authorizes on-demand certificate issuance. |
| `tlsTermination.excludeHosts` | `string[]` | Empty | SNI host patterns forwarded without TLS termination. With native SNI policy enabled, exclusions cannot override a policy denial; an excluded termination checks the complete TCP policy chain. Wildcards are supported. In static SNI matching, an identical pattern in both lists belongs to `excludeHosts` (case-insensitive); repeated patterns are registered once. Different overlapping patterns retain Envoy's most-specific-match precedence. |
| `extProc` | `ExtProcProvider` | Inherit global | Per-gateway external-processing override. An explicitly empty provider disables it for this gateway. |
| `tls.origination` | `UpstreamTlsSettings` | TLS 1.2–1.3 and eight cipher suites | Per-gateway upstream TLS defaults and overrides; see below. |
| `upstreamTrustBundle` | `UpstreamTrustBundle` | Built-in public CA package | Additional CA sources for destination TLS and application-level HTTPS CONNECT. |
| `proxyTrustBundle` | `UpstreamTrustBundle` | Built-in public CA package | Additional CA sources for HTTPS forward proxies selected by SecurityProfile `actions.proxy.url` on this gateway. See [HTTPS proxy CA trust](#https-proxy-ca-trust). |
| `dnsCache` | `DnsCacheSettings` | `16384` hosts / `4096` pending requests | Shared DNS cache budgets per gateway process. |
| `http.acceptHttp10` | Boolean | `true` | Accept HTTP/1.0 on business HTTP listeners; explicitly `false` rejects it. |
| `http` | `GatewayHttpSettings` | See below | Business HTTP protocol, stream timeout, and routing settings. |
| `tcp` | `TcpSettings` | See below | TCP forwarding connection timeouts, including the TLS termination relay. |
| `tcpPassthrough` | `TcpPassthroughMatch[]` | Empty | Forward matching original destination CIDRs/ports as TCP without HTTP/TLS inspection. |
| `enableHostnameConnect` | Boolean | `false` | Accept `hostname:port` on the native gateway's outer [HBONE CONNECT](../design/egress-gateway-protocol-and-dfp.md#hbone-connect-targets). Porter resolves absolute names to IPv4 before CONNECT limits and destination checks. |
| `disableClientConnect` | Boolean | `false` | Reject [client CONNECT requests](#client-configured-forward-proxies) with HTTP 403 on cleartext HTTP and terminated HTTPS. |
| `connectRateLimit` | `LocalRateLimitSettings` | Unset | Local token-bucket limit for new HTTP/2 CONNECT streams. |
| `connectConcurrencyLimit` | `ConnectConcurrencyLimitSettings` | Unset | Shared limits on active TCP CONNECT streams, grouped by trusted filter state. |
| `bandwidthLimit` | `BandwidthLimitSettings` | Unset | Per-filter-state TCP byte shaping on CONNECT, shared across connections and workers in one gateway process. |
| `serviceEntries` | `EgressServiceEntry[]` | Empty | Endpoint IPs and allowed host identities. Envoy retains a matching original destination without resolving its hostname again. |
| `accessLogFormat` | `AccessLogFormat` | Built-in JSON | Format of the built-in `envoy` access-log provider on stdout for this gateway. See below. |

### DNS cache

Set `egressGateways[].dnsCache` to size the shared resolver in each gateway process.
HTTP and TCP modules share DNS answers and a pending-request budget across
listeners and policy updates. Rust selects and authorizes an IP:port, then Envoy's
`ORIGINAL_DST` cluster connects to it; HTTP Host and TLS identity remain unchanged.

```yaml
egressGateways:
- name: agentio-egress
  namespace: agentio-system
  dnsCache:
    maxHosts: 16384
    maxPendingRequests: 4096
```

| Field | Default when omitted | Description |
| --- | --- | --- |
| `maxHosts` | `16384` | Maximum cached DNS records across all ports. The resolver evicts records at capacity. Must be positive. |
| `maxPendingRequests` | `4096` | Maximum requests waiting for DNS, including multiple requests for the same host. HTTP and TCP share this budget. Cache hits do not consume it. Must be positive. |

Omitting `dnsCache`, using `{}`, or omitting individual fields uses these defaults.
`hostTtl` has been removed and no longer affects DNS behavior. DNS answers expire according to each record’s TTL.

DNS is IPv4-only for hostname lookups; explicit numeric targets support both
IP families. DNS cache capacity does not limit Envoy's upstream connection pools or
`ORIGINAL_DST` host map. Envoy reclaims unused original-destination hosts separately.
Monitor gateway memory, DNS load, errors and upstream connections when sizing it.

Gateway API `parametersRef` ConfigMaps accept the same block in `data.config`,
without the `egressGateways` wrapper or gateway name and namespace.

Native gateways apply DNS capacity and pending-limit changes through LDS/RDS without
restarting Pods. Matching settings share one resolver generation; changed settings
create a new generation with empty caches on the same two-thread runtime. New TCP
connections and HTTP requests use their accepted configuration, including HTTP
requests on existing connections. Unchanged consumers and in-flight DNS requests
retain their old generation until their configuration or request is released.
During convergence, old and new caches and pending budgets coexist. Invalid updates
leave the accepted configuration unchanged. Each new resolver
generation reads the current system DNS configuration once. Existing generations
do not watch system DNS server changes; restarting the gateway reloads them.
Changing `deniedCIDRs` requires no resolver replacement or restart: each request
checks cached answers against its accepted policy snapshot. Existing TCP connections
retain their original policy.

### TCP passthrough

Use `egressGateways[].tcpPassthrough` for database connections, custom protocols,
or server-first protocols that must connect upstream before sending client data.
Matching connections go directly to the original CONNECT destination as TCP.
The gateway does not inspect HTTP/TLS, terminate application TLS, resolve SNI/Host,
or execute SecurityProfile application rules on this path.

```yaml
egressGateways:
- name: agentio-egress
  namespace: agentio-system
  tcpPassthrough:
  - cidrs: ["10.20.0.0/16"]
    ports: [3306, 5432]
  - cidrs: ["192.168.10.20/32"]
  - ports: [6379]
```

Entries are ORed. Within an entry, CIDRs and ports are ANDed; values within each
list are ORed. CIDRs match the original destination IPv4/IPv6 address. With
`enableHostnameConnect: true`, Porter resolves HBONE hostname targets as absolute DNS names.
The gateway uses the first IPv4 answer for both CIDR matching and TCP passthrough.
IP literals skip DNS.
The first matching entry selects passthrough; all entries use the same forwarding
behavior, so their order does not change which destinations bypass inspection.
CIDRs with host bits are normalized to their network prefix (`10.20.1.2/16` matches
`10.20.0.0/16`).
An omitted dimension matches any value; an empty entry (`{}`) selects all TCP
connections. An omitted or empty `tcpPassthrough` list preserves existing inspection.
The setting applies to every workload using this gateway and is also available in
the Gateway API parametersRef configuration.

TCP passthrough selects processing, not permission: Sandbox-side TrafficPolicy,
CONNECT identity checks, admission limits, TCP timeouts and access logging remain
in effect.

### HTTP protocol

Business HTTP listeners accept HTTP/1.0 by default, both for plaintext traffic and HTTP after TLS termination. Set `egressGateways[].http.acceptHttp10: false` to reject HTTP/1.0 on a particular gateway:

```yaml
egressGateways:
- name: agentio-egress
  namespace: agentio-system
  http:
    acceptHttp10: false
```

Omitting `http`, using `http: {}`, or setting `acceptHttp10: true` enables HTTP/1.0. Requests still require a valid authority, supplied by a `Host` header or extracted from an absolute request URL; no default host is configured. This setting also applies to Gateway API `parametersRef` configuration. It does not change the outer HTTP/2 CONNECT tunnel or TLS passthrough traffic. Preserve other gateway entries and settings when updating the `egressGateways` list.

Envoy gateways preserve an upstream `Server` response header and do not add one when it is absent. The router also suppresses its generated `x-envoy-*` headers, including `x-envoy-upstream-service-time`. Headers supplied by upstream services or external processors are passed through.

The protocol names used in access-log expressions and CEL filters are listed in [Gateway protocol names](../design/gateway-protocol-names.md).

### Access-log format

Set `egressGateways[].accessLogFormat` in AgentioConfig to customize a gateway's access logs. Choose either `json` for a JSON object or `text` for a text template. Both support [Envoy access-log substitution operators](https://www.envoyproxy.io/docs/envoy/latest/configuration/observability/access_log/usage). The format applies to HTTP and TCP logs, CONNECT failures, listener filter-chain misses, and SNI denials when SNI policy enforcement is enabled. The TLS-termination relay itself does not emit duplicate application logs.

For example, put this AgentioConfig fragment in the `data.config` of `agentio-config` or `agentio-config-primary`. With Helm, put the same fragment under `agentiod.config.values`. Preserve the other gateway entries and settings when updating the list, because `egressGateways` uses list replacement semantics.

```yaml
egressGateways:
- name: agentio-egress
  namespace: agentio-system
  accessLogFormat:
    json:
      start_time: "%START_TIME%"
      scheme: "%REQ(:SCHEME)%"
      protocol: "%PROTOCOL%"
      authority: "%REQ(:AUTHORITY)%"
      requested_server_name: "%CEL('agentio.tls.outer_sni' in filter_state ? filter_state['agentio.tls.outer_sni'] : connection.requested_server_name)%"
      upstream_address: "%UPSTREAM_REMOTE_ADDRESS%"
      response_code: "%RESPONSE_CODE%"
      denial_reason: "%FILTER_STATE(agentio.egress.denial_reason:PLAIN)%"
```

The JSON object replaces the complete default format; its fields are not merged with the defaults. Nested objects and typed values are supported. Unavailable JSON values may be omitted or appear as `null`; log consumers should accept both. This example's illustrative output after HTTPS termination is:

```json
{"start_time":"2026-09-11T10:00:00.000Z","scheme":"https","protocol":"HTTP/2","authority":"api.example.com","requested_server_name":"api.example.com","upstream_address":"203.0.113.10:443","response_code":200,"denial_reason":null}
```

`scheme` distinguishes HTTP from terminated HTTPS; `protocol` is the HTTP version. The SNI expression preserves the original ClientHello name after TLS termination and falls back to the current connection's SNI for passthrough TLS. HTTP authority remains a separate field. TCP logs have no HTTP scheme or request headers.

The default JSON format includes `route_name` and `upstream_protocol` when available. For example, a request on `proxy-https-via-http` can use HTTP/2 to the origin over an HTTP/1.1 CONNECT tunnel. The `connect_authority` field identifies the CONNECT target. For tunneled HTTPS, `proxy_address` identifies the proxy socket destination even when `upstream_address` names an internal listener.

Use `log_type` to distinguish HTTP requests (`DownstreamEnd`) from TCP connections (`TcpConnectionEnd`). An internal forward proxy CONNECT tunnel emits a TCP record at close only when Envoy sets a response flag and the configured Telemetry filter matches. Check `transport_failure_reason` for errors such as `tunnel_response:502`. Filters that require an HTTP status code can suppress these TCP records.

Normal tunnel closure produces no extra log, even when multiple HTTP requests shared the tunnel. Some disconnects after CONNECT have no tunnel flag, so check the HTTP request logs as well. Ordinary TCP and TLS passthrough retain their connection logs. The outer HBONE CONNECT still logs only failures with status 400 or higher.

The default format includes `denial_reason: "sni_policy_denied"` for connections rejected by SNI policy, `"tcp_policy_denied"` when TLS falls through to a rejecting TCP rule, and `"service_entry_denied"` for ServiceEntry TLS identity mismatches or unsupported opaque TCP. The native connection-policy module reports absent or malformed TLS SNI as `"sni_missing"` or `"sni_invalid"`, and missing, unavailable, or invalid policies as `"connection_policy_missing"`, `"connection_policy_unavailable"`, or `"connection_policy_invalid"`. These connections close directly without an upstream connection or application response. Listener access logs preserve the captured reason using the configured TCP log provider, format, and filter. HTTP errors and connection failures continue to use their existing response and transport fields. Custom formats can retain the reason with the `denial_reason` entry shown above.

TCP denial logs report `response_code_details: "direct_response"` instead of an upstream failure and have no upstream cluster or address. The old deny TCP proxy counters and `BlackHoleCluster` are no longer generated; use `denial_reason` to identify policy rejections.

For connection and routing diagnostics, add the following optional entries to your custom `accessLogFormat.json` object. Connection IDs are local to each hop within one Envoy process.

```yaml
upstream_cluster: "%UPSTREAM_CLUSTER%"
filter_chain: "%FILTER_CHAIN_NAME%"
upstream_connection_id: "%UPSTREAM_CONNECTION_ID%"
upstream_local_address: "%UPSTREAM_LOCAL_ADDRESS%"
```

To use text output instead, replace `accessLogFormat` with:

```yaml
accessLogFormat:
  text: |
    [%START_TIME%] %REQ(:SCHEME)% %REQ(:METHOD)% %REQ(:AUTHORITY)% %PROTOCOL% %RESPONSE_CODE% upstream=%UPSTREAM_REMOTE_ADDRESS%
```

Agentio appends a trailing newline if it is missing. Unavailable values in text output use Envoy's `-` placeholder. Do not set `text` and `json` together; blank text and an empty `json` object are rejected. Omitting `accessLogFormat` or setting it to `{}` restores the built-in JSON format.

ConfigMap updates take effect without restarting `agentiod` or the gateway. Formatting is scoped to the configured gateway. Telemetry still controls whether the logs are enabled and which requests are logged, including the existing CONNECT and listener failure filters. Gateway API `parametersRef` ConfigMaps accept the same `accessLogFormat` field.

Agentio validates the configuration structure; Envoy validates substitution operators and CEL expressions when it receives the configuration. An unsupported operator or malformed expression can cause Envoy to reject the listener update.

### Client-configured forward proxies

By default, a workload can use an HTTP or HTTPS proxy, for example through `HTTPS_PROXY`, to request a CONNECT tunnel. The workload chooses the proxy, which may be on a private network. Allowing the requested tunnel destination does not establish trust in that proxy. The proxy decides where to connect and can reach destinations outside the gateway's control. On native gateways, `egressAuthorization.deniedCIDRs` restricts the proxy address the gateway dials. It cannot restrict the proxy's own outbound connections.

If workloads do not need CONNECT tunnels, set `disableClientConnect` on the corresponding Envoy gateway in `egressGateways`. Keep any existing settings on that entry.

```yaml
egressGateways:
  - name: egress-gateway
    namespace: agentio-system
    disableClientConnect: true
```

The gateway returns HTTP 403 before external processing for CONNECT requests over cleartext HTTP or HTTPS it terminates. For an HTTPS proxy, the gateway must terminate TLS for the **proxy hostname** to inspect CONNECT. The setting leaves the outer HBONE CONNECT transport and established tunnels intact. It does not block ordinary HTTP proxy requests such as an absolute-form GET, TLS passthrough, or opaque TCP traffic.

### TLS termination for HTTPS inspection

An HTTPS connection reaches gateway HTTP filters such as EPE only when its SNI host is selected for TLS termination. A routed HTTPS connection that is not terminated stays on the TCP forwarding chain and bypasses request-level `SecurityProfile` evaluation.

Native Envoy gateways resolve the actual ClientHello SNI for TLS passthrough and connect to that name on the original destination port. They do not fall back to the original destination IP when SNI is absent or resolution fails. The gateway's DNS destination restrictions apply to this resolution. TLS passthrough preserves the client's TLS handshake; it does not create an additional upstream TLS layer.

Native gateways require a valid SNI hostname before selecting a TLS filter chain. The Rust listener turns missing or malformed SNI, including names containing a port, into a `deny` action; the Envoy matcher selects the rejection chain without connecting upstream. TCP allow rules, excluded hosts and fixed ServiceEntry endpoints do not bypass this check; it also applies when SNI traffic policy is disabled. An HTTPS URL with a literal IP usually sends no SNI and is therefore rejected. Explicit `tcpPassthrough` routes skip HTTP/TLS inspection and retain their opaque TCP behavior.

After TLS termination, non-HTTP TCP payloads and application-level CONNECT requests use the saved outer SNI to resolve the upstream destination and verify its certificate, retaining the original destination port. Nested TLS or an inner CONNECT authority cannot select a different outer destination. HTTP requests continue to require an authority consistent with the outer SNI. Matching `serviceEntries` preserve the explicitly bound original endpoint instead of resolving SNI again, including TLS passthrough and post-termination forwarding.

Configure all three parts of the trust boundary:

1. Select hosts to inspect. With SNI traffic policy disabled, set `tlsTermination.includeHosts` in the `egressGateways` entry whose `name` and `namespace` match the gateway ServiceAccount. With SNI traffic policy enabled on the native Envoy gateway, use an HTTPS-capable `SecurityProfile` rule that selects the calling workload and matches the SNI and destination port. Use `actions: {}` to select termination without adding an HTTP action. A match in `tlsTermination.excludeHosts` prevents a selected termination. [HTTPS processing examples](../tasks/configure-additional-ext-procs.md#terminate-https-for-one-host-and-pass-another-through)
2. Configure the MITM signing CA. For production, select `SECRET` mode and provide a Secret containing `ca.crt` and `ca.key`; the default `SELF_SIGN` mode maintains a control-plane-managed CA in a Secret.
3. Configure calling workloads to trust the MITM CA. Set `agentiod.injector.clientTrust.enabled: true` to combine and distribute public CAs with the MITM trust bundle and inject Python/Node.js/curl trust environment variables into newly created business containers. This master switch defaults to disabled and is independent of the data-plane profile. Namespace and Pod labels `client-trust.agentio.kruise.io/inject: "true"` enable CA injection into workloads without a sidecar; Pod labels take precedence. Ambient installations use CA-only admission. See [client CA trust](../tasks/configure-client-ca-trust.md) for container selection, overrides, custom sources and the rollout required for existing Pods, and the [Istio integration guide](../integrations/istio-ambient.md) for using an existing mesh. For clients that read a fixed system CA file, [mount the bundle at that path](../tasks/configure-client-ca-trust.md#mount-the-bundle-at-a-system-ca-file). Do not disable certificate verification as a production workaround.

The following values select two hosts for static TLS termination. Use them with SNI traffic policy disabled and an operator-managed CA in the `agentio-mitm-ca` Secret in `agentio-system`.

```yaml
agentiod:
  mitm:
    signMode: SECRET
    secretNamespace: agentio-system
    secretName: agentio-mitm-ca
  config:
    values:
      egressGateways:
        - name: agentio-egress
          namespace: agentio-system
          tlsTermination:
            includeHosts:
              - api.example.com
              - mcp.example.com
```

The Secret coordinates and gateway namespace must be consistent. See [MITM certificate environment variables](agentiod-environment-variables.md#on-demand-tls-certificates) for the complete signing settings.

### Upstream CA trust

Use `upstreamTrustBundle.additionalSources` to trust private CAs while retaining the built-in public CA package. Each entry must select exactly one `configMapRef` or `secretRef`, with an explicit `name` and `key`. Both kinds are resolved in the **mesh root namespace**, even when the gateway is declared in another namespace. References do not accept a `namespace` field.

For example, create these sources in `agentio-system` when that is the root namespace:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: company-ca
  namespace: agentio-system
data:
  ca.crt: |
    <COMPANY_CA_CERTIFICATES_PEM>
---
apiVersion: v1
kind: Secret
metadata:
  name: partner-ca
  namespace: agentio-system
type: Opaque
stringData:
  ca.crt: |
    <PARTNER_CA_CERTIFICATES_PEM>
```

Reference them from the gateway configuration:

```yaml
egressGateways:
  - name: egress-gateway
    namespace: sandbox-traffic-system
    upstreamTrustBundle:
      additionalSources:
        - configMapRef:
            name: company-ca
            key: ca.crt
        - secretRef:
            name: partner-ca
            key: ca.crt
```

Each selected key must contain one or more PEM CA certificates. The controller rejects private keys, non-CA service certificates, empty sources, and malformed PEM. Use `data` for ConfigMaps and `data` or `stringData` for Secrets. The controller merges and deduplicates these certificates with the built-in public CA package for destination TLS and application-level HTTPS CONNECT. Hostname verification remains enabled. The workload `clientTrustBundle` and the MITM signing CA are configured separately.

Agentiod watches both `upstreamTrustBundle` and `proxyTrustBundle` sources and applies valid updates without a gateway restart. For Envoy gateways, an invalid reference, a missing source or data key, or invalid certificates cause Agentiod to report a trust error for the affected gateway and field. Each bundle keeps its own last valid CA set, or uses the public CA package until its first successful load. Other valid gateway settings can still be published.

Remove entries, or set `additionalSources: []`, to remove their contribution. A CA remains trusted if it is still present in another source or the public package. Existing TLS connections can remain active until they close.

`agentiod` always loads the public CA package at startup. Standard images provide it at `/usr/local/share/agentio/trust-package/cert-manager-package-debian.json`; set `AGENTIO_CLIENT_TRUST_PACKAGE_PATH` only to override this path. An empty path or an unreadable or invalid package prevents startup.

Gateway API `parametersRef` ConfigMaps accept the same `upstreamTrustBundle` block in `data.config`, without the `egressGateways` wrapper. Trust sources still resolve in the mesh root namespace, independently of the parameters ConfigMap namespace.

### HTTPS proxy CA trust

Set `proxyTrustBundle` on an `egressGateways` entry to trust private CAs for
all HTTPS forward proxies selected by SecurityProfile `actions.proxy.url` on
that native gateway. Put this fragment in ConfigMap `data.config` or under Helm
`agentiod.config.values`.

```yaml
egressGateways:
  - name: egress-gateway
    namespace: sandbox-traffic-system
    proxyTrustBundle:
      additionalSources:
        - configMapRef:
            name: forward-proxy-ca
            key: ca.crt
```

For Gateway API `parametersRef`, put the `proxyTrustBundle` block directly in
the referenced ConfigMap's `data.config`.

The ConfigMap or Secret must be in the mesh root namespace and contain PEM
CA certificates. Agentiod merges the configured CAs with its built-in public
CA package. The gateway verifies the proxy's certificate chain with this bundle
and checks its name against the host in the HTTPS URL. Origin TLS uses the
gateway's `upstreamTrustBundle`, including TLS inside a CONNECT tunnel.

Updates and fallback follow the same rules as [upstream CA trust](#upstream-ca-trust).

### Upstream TLS defaults

When the sandbox egress gateway originates TLS to a destination or an HTTPS proxy, it explicitly allows TLS 1.2 through TLS 1.3. Its TLS 1.2 cipher list contains the six ECDHE AES-GCM and ChaCha20-Poly1305 suites, followed by `AES128-GCM-SHA256` and `AES256-GCM-SHA384` for older public servers without ECDHE support. Connections negotiating these two RSA suites do not provide forward secrecy. TLS 1.3 cipher suites are managed separately by Envoy.

Upstream CA and hostname verification remain enabled. Session resumption is disabled for EPE mTLS and downstream TLS termination. These settings do not change connections forwarded without termination.

Override the upstream defaults per gateway with `tls.origination`:

```yaml
agentiod:
  config:
    values:
      egressGateways:
      - name: agentio-egress
        namespace: agentio-system
        tls:
          origination:
            minProtocolVersion: TLSV1_2
            maxProtocolVersion: TLSV1_3
            cipherSuites:
            - ECDHE-ECDSA-AES128-GCM-SHA256
            - ECDHE-RSA-AES128-GCM-SHA256
            - ECDHE-ECDSA-AES256-GCM-SHA384
            - ECDHE-RSA-AES256-GCM-SHA384
            - ECDHE-ECDSA-CHACHA20-POLY1305
            - ECDHE-RSA-CHACHA20-POLY1305
```

This example removes RSA key-exchange suites. For a raw ConfigMap `data.config`, start at `egressGateways` without the Helm `agentiod.config.values` wrapper. Preserve the other gateway fields and gateway entries when replacing the list.

| Field | Default | Behavior |
| --- | --- | --- |
| `minProtocolVersion` | `TLSV1_2` | Accepts `DEFAULT`, `TLSV1_2`, or `TLSV1_3`. |
| `maxProtocolVersion` | `TLSV1_3` | Same values; cannot be below the effective minimum. |
| `cipherSuites` | Eight suites described above | A non-empty list replaces the default list in order; omitted or empty lists restore defaults. Only affects TLS 1.2. |

`DEFAULT` or an omitted version uses that field's default. Set only `maxProtocolVersion: TLSV1_2` for TLS 1.2 only, or only `minProtocolVersion: TLSV1_3` for TLS 1.3 only. Cipher names must be explicit Envoy/OpenSSL names recognized by the controller; unknown names, expressions such as `ALL`, and duplicates are rejected. Invalid settings reject the configuration layer.

The override applies to both destination and HTTPS proxy TLS origination on the matching gateway. CA verification, hostname verification, and session cache behavior cannot be disabled through this API. Domain-specific TLS overrides are not currently supported; `tlsTermination.excludeHosts` selects TLS passthrough.

Gateway API `parametersRef` ConfigMaps accept the same `tls.origination` block in `data.config`, alongside `tlsTermination`, without an `egressGateways` wrapper or embedded gateway name and namespace.

### HTTP routing and TCP timeouts

All paths below are relative to an `egressGateways[]` entry. `http.routing.fallback` applies only when no host override matches; overrides replace the complete timeout/retry policy and do not inherit missing fields from the fallback. An override for `*` replaces the fallback policy.

| Field | Default | Description |
| --- | --- | --- |
| `tcp.idleTimeout` | `1h` | Closes an idle TCP connection. |
| `tcp.maxConnectionDuration` | Unset | Absolute lifetime of a downstream TCP connection. |
| `http.streamIdleTimeout` | `30m` | Closes an idle HTTP stream, including WebSocket and server-sent event streams. |
| `http.routing.fallback.timeout` | `0s` | Total timeout for the fallback route. `0s` disables the timeout. |
| `http.routing.fallback.retries` | Unset | Retry policy using Istio's [`HTTPRetry`](https://istio.io/latest/docs/reference/config/networking/virtual-service/#HTTPRetry) fields. |
| `http.routing.hostOverrides[].hosts` | Empty | Exact or wildcard destination host patterns, matched independently of the request port. `*` overrides the default route settings; duplicate patterns across or within overrides are rejected case-insensitively. |
| `http.routing.hostOverrides[].settings` | Unset | `timeout` and `retries` applied to the matching hosts. |

For connections to HTTP and HTTPS forward proxies, `agentiod` sets Linux `TCP_USER_TIMEOUT` to 60 seconds by default. This covers HTTP requests, tunneled HTTPS and TLS passthrough via a proxy. Direct connections retain their existing settings.

The kernel can close the connection when sent data remains unacknowledged or the proxy's zero receive window prevents sending queued data for too long. A slow receiver can therefore interrupt an upload. This option sends no idle probes and imposes no response deadline on an acknowledged request.

Set [`AGENTIO_GATEWAY_PROXY_TCP_USER_TIMEOUT`](agentiod-environment-variables.md#environment-variable-reference) on `agentiod` to change the timeout across gateways. Use a duration in whole milliseconds, such as `90s`, or `0s` to leave the socket option unset.

### CONNECT rate limiting

Each accepted HTTP/2 CONNECT stream consumes one token.

Use the same `rateLimits[].actions[]` and `descriptors[].entries[]` grouping format as concurrency and bandwidth limits. `filterState` reads a trusted string value; `genericKey` supplies a fixed value. Each action group produces a separate ordered descriptor, so sandbox and gateway-wide limits can apply together:

```yaml
connectRateLimit:
  rateLimits:
    - actions:
        - filterState: {key: agentio.sandbox.id, descriptorKey: sandbox}
    - actions:
        - genericKey: {descriptorKey: scope, descriptorValue: gateway}
  descriptors:
    - entries: [{key: sandbox}]
      tokenBucket: {maxTokens: 10, tokensPerFill: 2, fillInterval: 1s}
    - entries: [{key: scope, value: gateway}]
      tokenBucket: {maxTokens: 100, tokensPerFill: 20, fillInterval: 1s}
```

Only the configuration grouping is shared: CONNECT rate limiting still uses Envoy's native local rate limit filter, including its matching and bucket lifecycle. Supply identity in a preceding trusted filter. Legacy `entries[].cel` configurations remain accepted when `rateLimits` is omitted; combining the two forms is rejected.

Burst is already supported through `maxTokens`: for example, `maxTokens: 100`, `tokensPerFill: 10`, `fillInterval: 1s` permits an initial burst of 100 attempts and replenishes 10 tokens per second. No separate burst field is needed. Keep `perDownstreamConnection: false` for a shared gateway budget.

| Field | Default | Description |
| --- | --- | --- |
| `rateLimits[].actions[]` | Unset | Ordered `filterState` / `genericKey` sources, using the same format as bandwidth and concurrency. Multiple groups generate separate descriptors. |
| `tokenBucket` | Unset | Optional gateway-wide bucket, charged in addition to matching descriptor buckets. Retained as a shorthand; a fixed `genericKey` group can express the gateway total instead. |
| `tokenBucket.maxTokens` | `0` | Bucket capacity and initial token count. |
| `tokenBucket.tokensPerFill` | `1` | Tokens added on each fill interval when omitted or zero. |
| `tokenBucket.fillInterval` | Unset | Refill interval; it must be at least `50ms`. |
| `descriptors[]` | Empty | Descriptor-specific token buckets. Entry keys/order must match an action group when `rateLimits` is configured. Matching follows the native Envoy filter. |
| `descriptors[].entries[].key` | Empty | Descriptor key. |
| `descriptors[].entries[].value` | Empty | Exact value. Empty acts as a wildcard and creates a bucket for each distinct runtime value. |
| `descriptors[].entries[].cel` | Empty | Legacy CEL value source, supported only when `rateLimits` is omitted. In this form, each descriptor generates its own ordered action group; entries without CEL use their non-empty `value` as a constant. |
| `descriptors[].tokenBucket` | Unset | Bucket used by the matching descriptor. |
| `perDownstreamConnection` | `false` | Creates a token bucket for each ztunnel-to-gateway connection. It cannot be combined with wildcard descriptor values. |

### CONNECT concurrency limits

`egressGateways[].connectConcurrencyLimit` limits **active TCP CONNECT streams**, including upstream connection establishment. It is independent of `connectRateLimit` (new-stream rate) and `bandwidthLimit` (payload byte rate). All three can be enabled together.

```yaml
connectConcurrencyLimit:
  rateLimits:
    - actions:
        - filterState: {key: agentio.sandbox.id, descriptorKey: sandbox}
    - actions:
        - genericKey: {descriptorKey: scope, descriptorValue: gateway}
  descriptors:
    - entries: [{key: sandbox}]
      maxConcurrentStreams: 64
    - entries: [{key: scope, value: gateway}]
      maxConcurrentStreams: 4096
```

These numbers are examples, not capacity recommendations. Use a globally unique sandbox identity, or combine tenant and sandbox actions/entries.

| Field | Default | Meaning |
| --- | --- | --- |
| `rateLimits[].actions[]` | Required | Ordered `filterState` / `genericKey` sources, as for bandwidth limits. |
| `descriptors[].entries[]` | Required | Ordered entries matching an action group. An empty `value` creates a distinct bucket for each runtime value. |
| `descriptors[].maxConcurrentStreams` | Required | Positive active-stream limit for each matched key. |
| `maxDynamicBuckets` | `10000` | Maximum live wildcard-derived counters; exact descriptors do not consume this capacity. |

Behavior:

- All matching groups must have room; their counters are acquired together.
- Quota exhaustion is rejected rather than queued. A full stream quota returns 429; exhausted distinct-key capacity returns 503; missing required identity returns 403.
- Slots are held from admission until stream destruction.
- **Lowering a limit does not evict existing streams; it blocks new admission until the count is below the new limit.**
- Removing the setting disables admission control on existing instances and stops creating instances for new streams.
- Limits are per gateway process, not pooled across replicas.

Upgrade all gateway instances before enabling these limits; streams created while the limit was absent are not counted retroactively.

### CONNECT bandwidth limits

`egressGateways[].bandwidthLimit` limits the TCP payload carried by CONNECT. HTTP, TLS records, and other TCP payloads count toward the same budget; outer tunneling and TLS overhead do not. `connectRateLimit` continues to count **new CONNECT streams**; `bandwidthLimit` counts **bytes** and delays transmission with backpressure. Both settings can be enabled together.

```yaml
egressGateways:
  - name: agentio-egress
    namespace: agentio-system
    bandwidthLimit:
      rateLimits:
        - actions:
            - filterState:
                key: agentio.sandbox.id
                descriptorKey: sandbox
      descriptors:
        - entries:
            - key: sandbox
          bandwidthLimit:
            uploadBytesPerSecond: 10485760
            downloadBytesPerSecond: 52428800
            uploadBurstBytes: 1048576
            downloadBurstBytes: 5242880
```

Merge this fragment into the existing `data.config` or Helm `agentiod.config.values`; `egressGateways` uses list replacement, so preserve other entries and settings.

| Field | Default | Meaning |
| --- | --- | --- |
| `rateLimits[].actions[]` | Required | Ordered sources forming one composite descriptor. Multiple groups can enforce multiple budgets together. |
| `actions[].filterState.key` | Required for this source | Trusted filter state serialized as a nonempty UTF-8 string. |
| `actions[].filterState.descriptorKey` | Required for this source | Output descriptor key, unique within its group. |
| `actions[].genericKey` | Unset | Alternative fixed source with nonempty `descriptorKey` and `descriptorValue`. Each action specifies exactly one source. |
| `descriptors[].entries[]` | Required | Ordered `key`/`value` entries matching a complete action group. Empty or omitted `value` creates a distinct bucket for each actual value combination. |
| `descriptors[].bandwidthLimit.uploadBytesPerSecond` | Unlimited | Positive bytes/second from downstream to upstream. |
| `descriptors[].bandwidthLimit.downloadBytesPerSecond` | Unlimited | Positive bytes/second from upstream to downstream. At least one direction is required. |
| `descriptors[].bandwidthLimit.uploadBurstBytes` | One-batch pacing | Positive upload burst capacity in bytes; requires `uploadBytesPerSecond`. |
| `descriptors[].bandwidthLimit.downloadBurstBytes` | One-batch pacing | Positive download burst capacity in bytes; requires `downloadBytesPerSecond`. |
| `maxDynamicBuckets` | `10000` | Maximum wildcard-derived buckets per gateway process. |
| `bufferLimitBytes` | `65536` | Soft streaming watermark per stream. |

Behavior:

- All connections and workers matching a descriptor share its budget; reconnecting does not reset it.
- **Burst bytes are not a strict wire-level burst cap:** a callback batch larger than the burst capacity can exceed it. The whole batch is charged, and subsequent traffic waits for the outstanding debt, including after reconnecting.
- The native gateway's one-second internal protocol inspection deadline excludes bandwidth pacing waits. Silent clients still time out; increasing `listener_filters_timeout` with a GatewayPatch is unnecessary and reintroduces a wall-clock limit on queued connections.
- A complete exact descriptor takes precedence over wildcards; otherwise the first matching wildcard wins. Multiple matching action groups charge their budgets together.
- Missing required identity returns 403; a complete unmatched descriptor is unlimited; a new key exceeding dynamic capacity returns 503.
- Lowering capacity retains existing buckets but blocks new keys until space is available.
- **Router retries are unsupported on the bandwidth-shaped CONNECT chain;** do not add retry policies at the route or virtual-host level through patches.
- Removing the setting disables pacing on existing instances and stops creating instances for new streams.
- Limits are per gateway process, not pooled across replicas.

### Static service entries

For Envoy-backed gateways, a `serviceEntries` entry binds allowed host identities to endpoint IP addresses. The gateway matches the original destination IP restored from HBONE. For a matching IP, it validates HTTP Host / `:authority` or TLS SNI against the corresponding hosts, then retains the original IP and port without resolving the hostname again. This supports Pods using `hostAliases`: the Pod selects the endpoint, and the gateway keeps that choice.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `hosts` | `string[]` | Empty | Exact FQDNs matched against the HTTP Host / `:authority` and TLS SNI identities. Wildcards are not supported. At least one host is required, and a host must not repeat across the `serviceEntries` of one gateway. |
| `endpoints[].address` | String | Empty | IPv4 address matched against the original destination. At least one endpoint is required, and addresses must be unique within one entry. The client-selected endpoint is preserved. If several entries share an IP, their allowed hosts are combined. |

Host validation and target capture occur before EPE processing. When EPE target authorization is enabled, EPE checks the original endpoint against TrafficPolicy without DNS. A denied endpoint returns HTTP 403 without trying another endpoint or DNS. Endpoint matching does not authorize a request by itself.

An IP match with an unrelated HTTP Host returns HTTP 403. An unrelated or absent TLS SNI closes the connection. These failures do not fall back to normal forwarding. Opaque TCP addressed to a configured endpoint is rejected because it has no HTTP Host or TLS SNI to validate. If the IP does not match any entry, ordinary forwarding and authorization apply; a matching hostname alone does not select a static endpoint.

For enforcement, keep the EPE provider's request header mode as `SEND` (the default) and `failureModeAllow: false`. Upgrade the gateway and EPE together: an older gateway does not supply the ServiceEntry candidate, and an older EPE does not authorize it.

Entries cover ordinary HTTP, decrypted HTTPS, and TLS passthrough. SNI validation does not bypass the existing TLS termination/passthrough/deny policy. Passthrough cannot inspect the encrypted HTTP Host; terminate TLS if Host/SNI consistency must also be enforced. Application-level CONNECT requests retain their separate upstream-proxy route and do not capture a ServiceEntry target; when carried over TLS, the outer SNI is still checked against the proxy's endpoint binding.

Hosts are normalized to lowercase without a trailing dot; requests accept equivalent case and a trailing dot. Timeout and retry settings continue to follow the ordinary [HTTP routing rules](#http-routing-and-tcp-timeouts). An invalid entry — an empty host or endpoint list, a non-IPv4 address, a wildcard or duplicate host — rejects that configuration layer.

**Migration:** Envoy no longer selects or balances static endpoints by HTTP Host. Configure application DNS or `hostAliases` to send traffic to one of the declared endpoint IPs. The separate [agentgateway backend](../tasks/deploy-agentgateway.md) retains its documented host-based static routing behavior.

```yaml
egressGateways:
  - name: agentio-egress
    namespace: agentio-system
    serviceEntries:
      - hosts:
          - api.example.com
        endpoints:
          - address: 203.0.113.10
          - address: 203.0.113.11
```

## Gateway configuration migration

Agentiod accepts gateway xDS connections from `agentio-egress~` (Envoy) and
`agentio-porter~` (Porter). It rejects the old `waypoint~` node type, including
reconnections from an existing proxyv2 Pod. This applies to every egress gateway,
regardless of which policies are enabled.

While Agentiod still supports both versions, roll out the Agentio gateway and
Porter together. Verify that the new Pods receive xDS updates and forward
traffic. Drain and remove the proxyv2 Pods before upgrading Agentiod.

If you need a maintenance window, take the old Pods out of service before
switching the control plane. A running proxyv2 Pod can continue forwarding
new requests with stale configuration after Agentiod rejects its xDS reconnect.
A restarted proxyv2 Pod cannot obtain its initial configuration. To roll back,
restore a compatible Agentiod before bringing proxyv2 Pods back into service.

This change preserves ztunnel Address and Authorization subscriptions. The
gateway and Porter read SNI rules from SecurityProfiles, so an SNI-only update
no longer requires republishing Workloads.

The gateway configuration is grouped by protocol. The old fields are removed; update the complete gateway entries in both AgentioConfig sources and Gateway API `parametersRef` ConfigMaps:

| Removed path | New path |
| --- | --- |
| `connectionPool.tcp` | `tcp` |
| `connectionPool.http.streamIdleTimeout` | `http.streamIdleTimeout` |
| `connectionPool.http.defaultRoute` | `http.routing.fallback` |
| `connectionPool.http.routeOverrides` | `http.routing.hostOverrides` |
| `upstreamTls` | `tls.origination` |

`tlsTermination` retains its location, fields, and behavior. The moved timeout, retry, and TLS settings retain their defaults and matching semantics. HTTP/1.0 is now enabled by default; set `http.acceptHttp10: false` to disable it. Both values route HTTP/1.0 through the HTTP filter chain; disabling it rejects the request instead of forwarding it as opaque TCP.

Old paths are not aliases. AgentioConfig ignores them with a warning, so their settings do not take effect. Gateway API `parametersRef` payloads reject unknown fields, including these old paths. Migrate both sources when deploying the new control plane. Invalid updates retain the last effective configuration; retained configuration does not survive a process restart. External processor `clusterSettings` and EPE HTTP-callout `connectionPool` settings are separate APIs and are unchanged.

## Inspect configuration sources

Always inspect both ConfigMaps when debugging effective behavior:

```console
$ kubectl get configmap \
    agentio-config agentio-config-primary \
    --namespace agentio-system \
    --ignore-not-found \
    --output yaml
```

If `agentio-config-primary` contains the field you are troubleshooting, it takes precedence even after a successful `helm upgrade` changes `agentio-config`.

Inspect controller logs for parsing or application failures:

```console
$ kubectl logs deployment/agentiod \
    --namespace agentio-system \
  | grep -i 'agentio config'
```

## See also

- [Route traffic through an egress gateway](../tasks/route-traffic-through-egress-gateway.md)
- [Configure a TrafficPolicy](../tasks/configure-traffic-policy.md)
- [Get started with EPE](../getting-started/epe.md)
- [EPE configuration](epe-configuration.md)
