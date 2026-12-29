# SecurityProfile reference

`SecurityProfile` controls TLS connections, HTTP requests, and TCP forwarding destinations for selected Pods at the native egress gateway. `GlobalSecurityProfile` has the same `spec` but is cluster-scoped and can select Pods in every namespace. Agentio projects TLS connection selection into SNI policy; Egress Policy Enforcer (EPE) processes HTTP rules. `TrafficPolicy` and `GlobalTrafficPolicy` control destination routing.

The complete field schemas for both kinds are in the [SecurityProfile API reference](security-profile-api.md). This page explains the implemented evaluation behavior instead of duplicating the field reference.

## Scope, selection, and precedence

A `SecurityProfile` selects Pods only in its metadata namespace. A `GlobalSecurityProfile` has no namespace and its selector is considered for every Pod. An empty selector matches every Pod in that scope.

All matching profiles are ordered by lower `spec.priority` first (default `1000`), then earlier creation time, name, and namespace. Global and namespaced profiles are merged into that one order; an exact ordering tie places the global profile first because its namespace is empty.

For HTTP requests, priority applies to the **whole profile**. EPE evaluates the profile's matching HTTP rules in manifest order, then its TCP rules unless a [terminal HTTP action](#when-actions-stop-rule-evaluation) has already decided the request. EPE moves to the next profile only if the current one reaches no decision.

**Both TCP `Allow` and TCP `Deny` stop evaluation of all later HTTP and TCP rules.** For example, suppose two profiles with priorities `100` and `200` select the same workload. If the request reaches the TCP rules in profile `100`, the outcome depends on the first matching rule.

| TCP result in profile `100` | Effect on profile `200` |
| --- | --- |
| `Allow` | EPE skips profile `200`, including any HTTP `block` or header changes. Earlier request header changes are preserved. |
| `Deny` | EPE rejects the request without evaluating profile `200`, even if its HTTP rules would select `bypass`. |
| No match | EPE continues with the HTTP rules in profile `200`, followed by its TCP rules if needed. |

Independent TrafficPolicy and gateway restrictions still apply.

### Built-in protection for managed services

Agentiod always binds the xDS-only profile `global/agentio:system-services` to every Workload, whether Sandbox mode is enabled or disabled. If [`AgentioConfig.protectedBackends`](agentio-configuration.md#protected-backends) resolves to no addresses, the profile has no rules and evaluation continues to user policies. Otherwise, its rules run before all user profiles, including those with priority zero.

1. **Allow** the declared TCP Service ports listed in `allowPorts` on that Service's ClusterIPs. A match skips subsequent user policies. If any entry fails to match a declared TCP Service port, Agentiod reports an error and drops all exceptions for that Service.
2. **Deny** all remaining TCP ports on protected ClusterIPs and all TCP ports on EndpointSlice addresses. Backend addresses never inherit the Service port exception. Headless Services have only backend addresses.

The chart protects Agentiod, its optional policy pool and CRL Service, and managed EPE. Only the CRL Service allows port 80. Direct access to its backend on port 15018 and Agentiod discovery/CA on port 15012 stays blocked. Gateways and external providers require explicit entries.

Only reference Services whose Service and EndpointSlice writers you trust. Their addresses determine global policy, and the deny rule covers all TCP listeners sharing a protected IP.

Adding the first protected Service, removing the last one, or changing endpoints updates the shared TCP rules without changing Workload references. Enforcement applies where the gateway or an EPE using `--security-profile-source=xds` evaluates TCP rules. EPE in Kubernetes mode skips this profile. Direct traffic outside the gateway and proxy hops that skip TCP evaluation require separate controls.

## Failure behavior

EPE fails closed at every boundary:

- **Authoring.** A profile whose selector, regular expression, CEL expression, template, or action payload fails to compile keeps its last successfully compiled version. Without one, its selected Pods have no protection from that profile. The `epe_profile_stale` and `epe_profile_unenforced` metrics report these states.
- **Request time.** A runtime error — credential lookup, parameter or template evaluation, signing, or an unavailable provider — follows the failing action's `failStrategy`, whose default is `Block` (fail closed).
- **Provider availability.** If EPE itself is unavailable or returns an error, the gateway fails closed by default. Setting `failureModeAllow: true` lets traffic continue during those failures.

The one exception is inputs availability, which is not an authoring failure: a profile with a missing ConfigMap input still installs and enforces, while expressions that depend on `inputs` fail per the consuming action's failure policy.

Per-Sandbox rules obey the same authoring rule. A Sandbox is an OpenKruise Sandbox workload, the unit of identity and policy subject in Agentio. A Sandbox whose `agents.kruise.io/security-rules` annotation fails to compile keeps its previous rules when it has any, and enforces none otherwise.

## Sandbox policy annotations

Each Sandbox policy annotation accepts a single JSON or YAML document. Use a mapping for `agents.kruise.io/security-profile` and `agents.kruise.io/e2b-network`, and a list for the legacy `agents.kruise.io/security-rules`. Use `|` for multiline values so Kubernetes receives a string. Quote wildcards such as `"*.example.com"` in YAML.

A Sandbox can declare both annotations below. Agentio combines them into **one** inline SecurityProfile, evaluated after shared SecurityProfiles and GlobalSecurityProfiles:

```text
security-profile.rules → E2B.rules → security-profile.tcpRules → E2B.tcpRules
```

Terminal actions stop this chain. In particular, an E2B domain bypass or TLS passthrough can skip the native TCP rules. Native HTTP mutations run before E2B HTTP mutations; neither mutation alone grants access. If no application rule decides, the native TCP rules run before E2B TCP rules. The complete undecided chain defaults to allow. Independent TrafficPolicy restrictions still apply.

```yaml
metadata:
  annotations:
    agents.kruise.io/security-profile: |
      rules:
        - name: native-header
          match:
            - domains: [api.example.com]
              schemes: [https]
          actions:
            headerManipulation:
              set:
                - name: x-native
                  value: demo
      tcpRules:
        - name: deny-private
          match:
            - cidrs: ["10.0.0.0/8"]
          action: Deny
    agents.kruise.io/e2b-network: |
      allowInternetAccess: false
      network:
        allowOut: [api.example.com]
        rules:
          api.example.com:
            - transform:
                headers:
                  X-Tenant: demo
```

`security-profile` contains `rules`, `tcpRules`, `inputs`, and `audit`, without metadata, selector, or priority. ConfigMap inputs must use the Sandbox namespace. Token transformations use platform-configured CredentialProviders and their existing Sandbox-token authorization; direct Secret references are rejected for this entry point. Header assignments use the same [Go templates](#go-templates) as SecurityProfile resources. Token-transformation templates and input expressions retain their native behavior.

`e2b-network` contains the top-level fields `allowInternetAccess` and `network`. Agentio reads the supported egress fields and ignores other fields. Generated rules use the `agentio-e2b-` prefix. Use distinct names for your own rules. Omitted or true `allowInternetAccess` adds no default denial; false appends a final TCP Deny for both IP families, including private addresses. `network.allowOut` supports domains, wildcard subdomains, IP addresses, and CIDRs. Domain entries produce HTTP bypass and TLS passthrough rules; IP/CIDR entries produce TCP Allow rules. `network.denyOut` accepts only IPs/CIDRs, after E2B Allow rules. When a domain is allowed, TCP access to `8.8.8.8` is also allowed; `dnsServers` replaces that list, and `[]` disables this exception. DNS configuration inside the Sandbox and UDP enforcement remain outside this gateway policy.

`network.rules` applies header assignments to HTTPS requests before E2B bypass. Matching wildcard rules run from shortest to longest suffix, followed by the matching exact domain rule. Agentio applies all matching assignments in order. E2B itself selects only the most specific matching domain. Agentio renders these header values as Go templates. A later assignment to the same header replaces the earlier value, including within a single domain's operations. Each configured domain must have at least one header assignment. Header transforms select TLS termination, as do earlier native HTTPS processing rules. Applications must trust the proxy CA. Without those requirements, domain allow rules pass TLS through. Ingress settings remain the Sandbox Manager's responsibility. Agentio does not support `egressProxy` in this annotation.

Each annotation is a complete snapshot. Replacing or removing one preserves the other. The legacy `agents.kruise.io/security-rules` array remains supported, can coexist with `e2b-network`, and occupies the native rule position. Its header assignments also use Go templates. Set the legacy annotation to `[]` or remove it to clear only its rules. The legacy key conflicts with `security-profile` unless its value is an explicit empty array. EPE validates and compiles audit actions from all Sandbox profiles, including legacy arrays, in both Kubernetes and xDS modes. Agentiod validates the annotations and compiles SNI and TCP rules before publishing. If this step fails, it retains the previous Sandbox resource. EPE independently validates the HTTP policy and keeps its last accepted version on failure. Valid SNI and TCP changes can therefore reach the gateway even when EPE rejects the HTTP update. Sandbox Manager must write these annotations; Agentio does not change its creation API or migrate existing TrafficPolicies.

### Upstream proxy rules

Configure `actions.proxy` in a `SecurityProfile` or `GlobalSecurityProfile`
resource. Agentio rejects Sandbox policy annotations that contain
`actions.proxy`. Each proxy rule requires a match with explicit domains.
Use `domains: ["*"]` to match any domain.
For HTTP and terminated HTTPS, `proxy` selects the forward proxy and ends
evaluation of all remaining HTTP rules and `tcpRules` across matching profiles.
Place required denials before the proxy rule. When upgrading, move any
later HTTP checks that must still apply ahead of the proxy selection.

```yaml
spec:
  rules:
  - name: proxy-example
    match:
    - domains: ["api.example.com"]
      schemes: ["http"]
    actions:
      headerManipulation:
        set:
        - name: x-client
          value: worker
      proxy:
        url: "http://proxy.example:80"
```

The CRD checks that the URL has 1 to 2048 characters and starts with
`http://` or `https://` (case-insensitive). Agentio validates the full URL
and requires a host and an explicit port from 1 to 65535. It accepts a root
slash and rejects credentials, other paths, queries and fragments.

For HTTP and terminated HTTPS, EPE resolves the current request policy from its
configured source. For allowed requests that select a proxy, EPE sends the
proxy scheme, dial address and final request authority in dynamic
metadata. Envoy checks the proxy address before forwarding.
Policy changes can take effect on later requests over the same connection.

Porter supplies the connection-level SNI and TCP policy. TLS traffic reaches
HTTP proxy rules only after TLS termination. A TLS passthrough rule may select
its own SNI proxy.

Additional `ext_proc` providers can process proxied requests after the primary
EPE. Gateway administrators who configure both must preserve the request fields
EPE uses for matching and authorization, such as the path, policy-relevant
headers, and any inspected request body. Change those fields before EPE
evaluates the request.

Proxy rules use the Envoy forwarding path on compatible community gateways;
there is no separate proxy enable switch. Deploy matching Agentiod, EPE, Porter,
and gateway modules together. Configure the primary EPE to receive request
headers for HTTP and terminated HTTPS proxy rules.

HTTPS proxies selected by `actions.proxy.url` use Agentiod's public CA package
plus any CAs in the gateway's [`proxyTrustBundle`](agentio-configuration.md#https-proxy-ca-trust).
Origin TLS uses the gateway's `upstreamTrustBundle`. Route traffic that requires
a proxy through native gateways during a mixed-version rollout.

A configured forward proxy is a trusted destination. Once a rule selects it,
the gateway skips `tcpRules` for both the origin and the proxy, including
on TLS passthrough tunnels. Earlier terminal decisions still stand. In the example,
EPE sets `x-client` before selecting the proxy. Adding `bypass: true` to
the same rule is allowed and has no additional effect.

Envoy resolves the proxy hostname, applies the gateway's mandatory
`egressAuthorization.deniedCIDRs` to the dial address and verifies HTTPS
proxy certificates against the configured proxy name. The forward proxy
resolves the origin hostname and opens the connection to the origin.
The gateway cannot verify or control which origin IP the proxy uses.
Enforce restrictions on that connection at the forward proxy.

HTTPS request-level proxy rules require TLS termination for the requested
host and a primary EPE that receives
request headers. The gateway selects hosts for TLS termination using SNI traffic
policy when enabled or `tlsTermination.includeHosts` when disabled.
If `tlsTermination.excludeHosts` matches an SNI selected for termination, the
native gateway takes the TLS passthrough path and evaluates TCP policy.

An explicit `Passthrough` plus `proxy` rule applies when SNI traffic policy
(`agentiod.enableSNITrafficPolicy` in the chart) is enabled. When the switch is
disabled, connections follow the gateway's static TLS routing and TCP policy,
which can allow direct connections to origins.
The gateway's Rust module evaluates that rule at connection level and Envoy
tunnels the client TLS stream through the authorized proxy without HTTP policy
processing. Proxy failures reject the request or close the connection.

### Allow one database endpoint for one Sandbox

Add this annotation to the Sandbox's metadata. With no other applicable policy, this Sandbox can reach the database over gateway-routed TCP on port 5432. A connection to the same IP on port 5433, or to another IP on port 5432, reaches the catch-all deny.

```yaml
metadata:
  annotations:
    agents.kruise.io/security-profile: |
      {
        "tcpRules": [
          {"name": "allow-db", "match": [{"cidrs": ["192.0.2.10"], "ports": [5432]}], "action": "Allow"},
          {"name": "deny-rest", "match": [{}], "action": "Deny"}
        ]
      }
```

### E2B domain access with and without HTTPS inspection

The following are alternative JSON values for the same Sandbox annotation, `agents.kruise.io/e2b-network`. Used on their own, both allow `api.example.com` and deny other gateway destinations. Both set `network.dnsServers` to an empty list to disable the automatic TCP allowance for `8.8.8.8`. The Sandbox still needs working DNS.

**Pass TLS through.** With no other rule selecting TLS termination, a connection with SNI `api.example.com` stays encrypted through the gateway.

```json
{
  "allowInternetAccess": false,
  "network": {"allowOut": ["api.example.com"], "dnsServers": []}
}
```

**Set a header on HTTPS requests.** The header rule selects TLS termination for the same domain. Configure the gateway's signing CA and [client CA trust](../tasks/configure-client-ca-trust.md). The upstream then receives `X-Tenant: demo` on matching HTTPS requests.

```json
{
  "allowInternetAccess": false,
  "network": {
    "allowOut": ["api.example.com"],
    "dnsServers": [],
    "rules": {"api.example.com": [{"transform": {"headers": {"X-Tenant": "demo"}}}]}
  }
}
```

If the same Sandbox also has native `tcpRules`, E2B's domain bypass or explicit TLS passthrough can end evaluation before those TCP rules run. For an IP entry in `allowOut`, E2B generates a TCP allow instead. In that case a matching native TCP deny runs first.

## Rule structure and matching

Each entry in `spec.rules` has a unique `name`, at least one `match` clause, and `actions`. The clauses in `match` are ORed. Within a clause, every populated field is ANDed:

| Field | Behavior |
| --- | --- |
| `domains` | Required. `*` matches any host. `*.example.com` matches subdomains but not `example.com`; exact host matching is case-insensitive. |
| `paths` | ORed. `Prefix` is the default; `Exact` and RE2 `Regex` are supported. The query string is excluded. |
| `methods` | ORed and case-insensitive. The schema restricts the vocabulary to common HTTP methods. |
| `ports` | ORed. EPE uses authority port, HTTP/HTTPS inferred port, then an Envoy destination-port override. Port `0` never matches a non-empty list. |
| `schemes` | ORed and case-insensitive. |
| `headers` | ANDed. Header names are case-insensitive/lowercased; `Exact` is the default, with `Prefix` and RE2 `Regex` available. |
| `queryParams` | ANDed. `Exact` is the default, with `Prefix` and RE2 `Regex`. Only the first percent-decoded value for a repeated key is considered. |

Invalid regexes reject the whole profile version rather than silently making a rule non-matching. The request values and absence rules are detailed in [Request context](#request-context).

## TCP destination rules

Use `spec.tcpRules` for traffic routed through the native egress gateway. For raw TCP, the gateway checks the original destination IP and port. For direct HTTP forwarding, EPE checks the resolved forwarding IP and port. Selecting a [forward proxy](#upstream-proxy-rules) skips subsequent TCP checks. Both `Allow` and `Deny` stop evaluation of later profile rules. If every applicable profile passes without a decision, the default is allow. Independent TrafficPolicy and gateway restrictions still apply.

### Block SSH to a management subnet

This profile denies connections from Pods labeled `app: worker` in `agentio-demo` to TCP port 22 in the management subnet. Replace the namespace, label, and addresses in these examples with your own.

```yaml
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: worker-egress
  namespace: agentio-demo
spec:
  selector:
    matchLabels:
      app: worker
  tcpRules:
  - name: deny-management-ssh
    match:
    - cidrs: ["10.20.0.0/16"]
      ports: [22]
    action: Deny
```

The address and port must match the same clause. The rule denies `10.20.1.5:22`. Both `10.20.1.5:443` and `10.21.1.5:22` fall through to any remaining profiles.

### Allow only the database and registry destinations

Replace the previous profile's `tcpRules` with the following list under `spec`. A single IP in `cidrs` matches exactly one host (IPv4 `/32` or IPv6 `/128`). The two match entries keep each destination paired with its own ports.

```yaml
tcpRules:
- name: allow-database-or-registry
  match:
  - cidrs: ["192.0.2.10", "2001:db8::10"]
    ports: [5432]
  - cidrs: ["192.0.2.64/26"]
    ports: [443, 8443]
  action: Allow
- name: deny-rest
  match: [{}]
  action: Deny
```

The first rule allows either database address on port 5432 and any registry address in the subnet on port 443 or 8443. For example, `[2001:db8::10]:5432` and `192.0.2.65:8443` are allowed. The empty match clause in the last rule covers all IPv4 and IPv6 destinations on every port, so `[2001:db8::10]:443` and `192.0.2.65:5432` are denied. Keep this catch-all last.

### Check the destination after an HTTP header change

For this example, keep the selector from the first manifest and use the following `rules` and `tcpRules` under `spec`.

```yaml
rules:
- name: tag-api-requests
  match:
  - domains: [api.example.com]
    schemes: [http]
  actions:
    headerManipulation:
      set:
      - name: x-client
        value: worker
tcpRules:
- name: deny-internal-subnet
  match:
  - cidrs: ["10.20.0.0/16"]
  action: Deny
```

For a request to `http://api.example.com`, the header change lets evaluation continue. If the forwarding address is `10.20.1.5`, EPE denies the request on any port. If it is `192.0.2.10` and no later profile denies it, the request can reach the upstream with `x-client: worker`. The subnet deny also applies when the HTTP rule does not match. A matching HTTP `bypass: true` or explicit TLS `Passthrough` would skip this profile's TCP rules.

## Action order and actions

### When actions stop rule evaluation

For HTTP and terminated HTTPS, EPE matches rules against the original request.
Changing a header does not cause EPE to match the request again. A terminal
decision stops evaluation across all matching profiles, including later rules
in the same profile.

| Current action | Effect on request processing |
| --- | --- |
| `block` | Stop immediately, discard pending changes and return a local response. |
| `mcpToolPolicy` | Continue on allow. A denial returns a local response. |
| `headerManipulation` | Queue changes and continue. |
| `httpCallout` | A request decision of `continue` resumes processing. A decision of `respond` ends it with a local response. |
| `tokenTransformation` | Continue after credential injection. OAuth2 `DeviceAuthorization` and `Token` return local responses. |
| `proxy` | Select the forward proxy, preserve pending changes and skip remaining rules. |
| `bypass: true` | Preserve pending changes and skip remaining rules without selecting a proxy. |

Place required HTTP denials before a `proxy` or `bypass` rule. Both skip the
current profile's `tcpRules` and all later profiles. A request body check
already scheduled by an earlier action can still reject the request. The
native gateway still enforces [mandatory destination restrictions](agentio-configuration.md#egress-authorization)
on the address it connects to.

For example, a header change followed by a catch-all `block` still results in
a denial. Adding `bypass: true` to the header rule skips that later `block`.
A `block` in the same rule always runs first. See [HTTP actions](#http-actions)
for execution order and [failure behavior](#failure-behavior) for errors.

At connection setup, [TLS actions](#tls-connection-actions) decide whether to
deny or pass through the connection. Passthrough skips HTTP processing.
For [TCP destination rules](#tcp-destination-rules), both `Allow` and `Deny`
are terminal decisions.

### Proposed route and rewrite behavior

**Proposal only.** The current SecurityProfile API does not expose `route`
or `rewrite`. The proposed API would reserve both actions for trusted authors
of `SecurityProfile` and `GlobalSecurityProfile` resources. Sandbox policy
annotations, including legacy inline rules, would reject both actions, even
when a rewrite changes only the path. Sandbox annotations already reject
[`proxy`](#upstream-proxy-rules).

A successful `route` or `rewrite` would stop evaluation **after the matched
HTTP rule finishes**, without an explicit `bypass: true`. A rule could select
a destination, inject credentials and rewrite the request before skipping
the remaining HTTP rules, the current profile's `tcpRules` and all later
profiles. Even a path-only rewrite would skip a later default denial. Place
required HTTP denials first. Pending body checks and mandatory gateway
restrictions would still apply.

### TLS connection actions

`rules[].actions.tls.action` accepts `Deny` or `Passthrough`, with no default. `Deny` rejects the connection without decrypting TLS. It does not guarantee an HTTP response or a particular TLS alert. `Passthrough` forwards encrypted traffic without HTTP rule processing and can select an [upstream proxy](#upstream-proxy-rules). TLS actions exclude other HTTP actions and rule-level audit. Setting `bypass: false` is equivalent to omission. Profile-level audit applies only to HTTP rules.

With `agentiod.enableSNITrafficPolicy: true`, EPE checks the current policy before processing each HTTP request on a TLS connection terminated by the native gateway. If the original ClientHello SNI and destination now match an effective TLS `Deny`, the request receives HTTP `403` and new TLS handshakes fail. For CONNECT over HTTPS, this check uses the proxy SNI and destination, while HTTP rules still match the tunnel target. Switching to `Passthrough` alone does not revoke an established connection. Existing passthrough tunnels remain open.

The Helm chart passes this setting to managed EPE. For an external EPE deployment, set `AGENTIO_ENABLE_SNI_TRAFFIC_POLICY` to the same value as `agentiod.enableSNITrafficPolicy`. With the default `false`, the gateway uses static TLS selection and EPE skips the TLS policy check. HTTP rules still apply to decrypted requests.

```yaml
rules:
  - name: allow-pinned-client
    match:
      - domains: [pinned.example.com]
        ports: [443]
    actions:
      tls:
        action: Passthrough
  - name: deny-other-tls
    match:
      - domains: ["*"]
    actions:
      tls:
        action: Deny
```

Explicit TLS rules allow only `domains` and `ports` in each match clause. Domains match the TLS inspector's visible SNI, never the CONNECT authority. The native gateway rejects TLS without visible SNI before rule evaluation. `*` matches every remaining SNI; exact names and suffix wildcards require a non-empty SNI. Unmatched TLS is evaluated by `tcpRules` against the original destination. If allowed, it is forwarded to that address without decryption. Ports match the original destination port restored from CONNECT: values are ORed, an empty list allows any port, and a missing destination port never matches a restricted list. Each clause keeps its own domain/port pair.

The first matching connection rule decides, in profile order and then source rule order. HTTP rules also participate in connection selection: each clause with no `schemes` or with `https` selects TLS termination using its domains and ports. Paths, methods, headers, and query parameters are deferred to HTTP processing. Put passthrough exceptions before broader HTTP rules; an earlier HTTP rule may already select TLS termination. TLS rules themselves are excluded from EPE's HTTP processing and audit.

No matching connection rule preserves the existing passthrough default. Gateway exclusions still take precedence, and cleartext follows the existing HTTP path. The same projection applies to per-Sandbox security rules. Install the updated SecurityProfile CRDs and use matching Agentio control-plane, Porter, and gateway builds before using port-restricted rules.

### HTTP actions

EPE runs actions in this fixed order within each matched rule.

1. `block`
2. `mcpToolPolicy`
3. `headerManipulation`
4. `httpCallout`
5. `tokenTransformation`
6. `proxy`
7. `bypass`

**Upgrade note.** Earlier versions ran `bypass` first. Review every HTTP rule
that combines `bypass: true` with other actions, including rules without a
proxy. A same-rule `block` now rejects the request. Header changes, callouts,
credential transformations and MCP checks also run before bypass. To exempt
a request from those actions, move the exemption to a separate earlier rule.

`block` returns `statusCode` (default 403) with optional `body`. It cannot
share a rule with `proxy`. A successful proxy selection counts as `mutated`
in the audit log.

`mcpToolPolicy` checks MCP JSON-RPC `tools/call`. Its ordered `rules` match method and optionally tool names. Both `defaultAction` and `unsupportedVersionAction` default to `deny`, and `denyResponse` defaults to HTTP 403. It buffers complete request bodies and only understands MCP versions currently documented in [Configure MCP access control](../tasks/configure-mcp-access-control.md).

`headerManipulation.set[].value` is a Go template. A value such as `{{ .Pod.Name }}` resolves to the caller Pod name.

`tokenTransformation` injects credentials into resource requests. In OAuth2 mode, DeviceAuthorization and Token operations return a terminal local response; Resource remains non-terminal. It has these fields:

| Field | Behavior |
| --- | --- |
| `type` | `ApiKey` (default) injects a rendered credential into a target header; `AliyunSTS` re-signs Alibaba Cloud requests with a Security Token Service (STS) triplet; `OAuth2` brokers OAuth flows and injects Bearer credentials. |
| `credentialRef` | Required typed union: exactly one `secret` or `credentialProvider`. Deprecated flat `kind`/`name`/`namespace` values are normalized for compatibility but must not be mixed with the typed form. |
| `credentialRef.secret` | `name` is required; namespace falls back from reference to profile to source Pod. `ApiKey` reads `apiKey`; `AliyunSTS` reads `accessKeyId`, `accessKeySecret`, `securityToken`. |
| `credentialRef.credentialProvider` | `name` is required. `parameters` supplies metadata values from exactly one of `value`, `template`, or `cel`. Its namespace field is currently ignored. |
| `apiKey` | Required for `ApiKey`, ignored for `AliyunSTS`. Prefer `targetHeaders` plus `value`; all selected headers use the same value source. `targetHeaders.names` selects fixed names, while `targetHeaders.cel` returns dynamic names from the original request. When `targetHeaders` is present, EPE ignores legacy `when`, `targetHeader`, and `valueTemplate`. Without it, the legacy fields retain their existing single-header behavior. |
| `oauth2` | Required only for `OAuth2`. Select exactly one `operation` branch: `deviceAuthorization`, `token`, or `resource`. Shared `customResponse` belongs beside `operation`; `success` is Token-only. OAuth2 requires a parameter-free CredentialProvider reference and cannot be combined with `apiKey`. |
| `disabled` | Defaults to `false`; when true, leaves the configuration stored but does not mount the action. |
| `failStrategy` | `Block` is the default. ApiKey/STS failures return generic 403 for Block; Allow and Ignore pass the failed transformation through unmodified. OAuth2 requires Block and returns operation-specific OAuth errors. |

An unavailable signer type or malformed credential reference — including an uncompilable provider parameter CEL expression or template — rejects the profile version at the collection boundary, retaining any last-known-good version, as described under [Failure behavior](#failure-behavior). At request time, an unavailable credential, unresolved profile inputs, bad provider response, invalid header value, or signing error uses the token transformation's `failStrategy`. Provider details, TLS, and cache semantics are in [Credential provider](credential-provider.md).

`AliyunSTS` detects ACS3/V3, V1-ROA, and OSS V4 from the trimmed `Authorization` header. Their required prefixes are `ACS3-HMAC-SHA256`, `acs` (also requiring a `:`), and `OSS4-HMAC-SHA256`, respectively, each followed by a space. SLS V1 uses `LOG <AccessKeyId>:<Signature>` on `*.log.aliyuncs.com` endpoints and signs the existing `Content-MD5` for requests with a body. The same SLS endpoints support `SLS4-HMAC-SHA256` (V4). For other requests, V1-RPC is detected from a parseable raw query containing non-empty `Signature` and `AccessKeyId` parameters and exactly `SignatureMethod=HMAC-SHA1`. Unsupported signatures follow the configured `failStrategy` (`Block` by default, or unmodified forwarding for `Allow`/`Ignore`).

OAuth2 branch selection, credential-source restrictions, and response-field constraints are validated when the profile is compiled. The CRDs provide basic types and grant-set constraints without OAuth2 cross-field CEL. An invalid OAuth2 action rejects the profile version under the same collection rules described above. See [Configure OAuth credential isolation](../tasks/broker-oauth-credentials.md) for Content-Type decoding, scope and session boundaries, and a complete example.

## HTTP callouts

`rules[].actions.httpCallout` delegates request processing, response processing, or both to the named `httpCallout` extension provider in [EPE configuration](epe-configuration.md). The provider supplies the URL, timeout, and TLS settings.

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
  response: {}
  failStrategy: Block
```

Configure at least one of `request` or `response`. Omitting a phase disables it. An empty phase (`{}`) sends caller context and the HTTP method, scheme, authority and path for a request, or the status code for a response. The authority retains an explicit port and the path includes the query string.

Forwarded headers use lowercase names and arrays of values in gateway order, including for single-value headers. Ordinary headers and bodies are hidden by default. With headers enabled, omitting `filter` sends all ordinary headers, including credentials and cookies. A filter must contain exactly one non-empty `allowList` or `denyList`. Matching is case-insensitive and applies to `content-type` and `x-request-id` like any other header. Disabled headers ignore their filter.

The invocation uses the headers and body EPE received for that direction. EPE applies pending changes after evaluation, so a webhook does not receive headers queued by an earlier action in the same evaluation.

EPE sends one JSON `Invocation` per enabled direction, with `request` on the request path or `response` on the response path. When body disclosure is enabled, EPE buffers the complete body and includes `bodyBase64` alongside the selected headers. The `maxBytes` limit counts original bytes independently for each direction (default 1 MiB, maximum 8 MiB). EPE treats oversized or incomplete content as a callout failure before sending that direction's POST. All callout POSTs for the exchange share an outer `X-Request-ID`. The provider returns HTTP 200 with a JSON `Decision` that specifies `action: continue` or `action: respond`.

`failStrategy` defaults to `Block`. Provider lookup, transport, timeout, disclosure, and protocol errors follow this strategy; `Allow` and `Ignore` skip the failed callout's mutations and continue. A valid immediate response is always honored. Missing or wrong-type providers fail at execution time without fallback. Invalid phase, header-filter, or action configuration rejects the profile version during compilation and retains its last valid version.

For the fields in each message, see the [HTTPCallout API reference](httpcallout-api.md). For a runnable server and EPE integration steps, see [Develop an HTTPCallout server](../development/httpcallout-server.md).

## Audit configuration

`spec.audit` defines profile defaults. A non-empty `rules[].actions.audit` list replaces those defaults for that rule; an empty rule list inherits the profile list. Every audit action has a unique `name`, a required webhook `url`, optional boolean CEL `when`, and a webhook request:

- Request method is `POST` by default and may be `POST`, `PUT`, or `PATCH`.
- Timeout defaults to `2s` and must be 500 ms through 30 s.
- Headers and text/JSON body leaves are Go templates. JSON bodies preserve non-string values and render string leaves.
- Audit is asynchronous and fires after stream resolution. Template/evaluation failures drop that event; audit never changes the request verdict or upstream response.

Audit CEL sees `result` and `reasons` in addition to the request context. For example, `"filter_failed_open" in reasons` matches a failed transformation that left the request unchanged. See [outcome reasons](../design/epe-audit-delivery.md#outcome-reasons) for the complete list. Audit may send selected request, input, and match information to the webhook, so treat its endpoint as a data-disclosure boundary.

## Inputs and credential references

`spec.inputs` provides named configuration values to CEL and Go templates. Each entry contains exactly one `inline` string map or `configMap` source. A namespaced profile defaults a ConfigMap namespace to its own namespace; a global profile requires it. Inputs are resolved profile-wide, not per-rule and not per-request credentials.

A missing ConfigMap is an availability problem, not an authoring error: the profile still installs and enforces, while expressions that depend on `inputs` fail per the consuming action's failure policy. A statically invalid input — zero or two sources, or a global profile's ConfigMap reference without a namespace — rejects the profile version like any other compile error.

Use `credentialRef` for credentials and `inputs` for non-secret configuration such as tenant or routing labels. EPE does not redact input values in templates, provider metadata, or audit requests.

## Request context

Policy expressions see the same request tuple, caller identity, and profile inputs. The request tuple is built during request headers; `:authority` takes precedence over `host`.

| Attribute | Type | Source and absence behavior |
| --- | --- | --- |
| `host` | string | Authority/Host name without brackets or port. Empty if neither is sent. |
| `port` | int | Explicit authority port, inferred HTTP/HTTPS port, or Envoy `destination.port`. `0` if unavailable or invalid. |
| `path` | string | Portion of `:path` before `?`; empty when absent. |
| `method` | string | `:method`; empty when absent. |
| `scheme` | string | `:scheme`; empty when absent. |
| `headers` | map<string, string> | Request headers keyed in lowercase. In CEL, indexing an absent key raises a `no such key` evaluation error; duplicate values are collapsed to the last value supplied by Envoy. |
| `queryParams` | map<string, string> | First parsed value of each query parameter. Empty when there is no query. |

Path matching excludes the query string. Query matching uses the first percent-decoded value for a key.

### CEL variables

Audit conditions, credential provider parameters, and API key header expressions share the same request variables and CEL extensions. The table also lists variables specific to each expression type.

| Variable | CEL type | Values |
| --- | --- | --- |
| `request` | `map<string, dyn>` | `host`, `port` (int), `path`, `method`, `scheme`, `headers`, `queryParams`. |
| `pod` | `map<string, dyn>` | `name`, `namespace`, `ip`, `labels`. |
| `profile` | `map<string, string>` | `name`, `namespace` (empty for a global profile). |
| `rule` | `map<string, string>` | `name`. |
| `inputs` | `map<string, dyn>` | Named inline/ConfigMap inputs; nil when none are configured. Any read fails when the profile's inputs are unavailable. |
| `token` | string | `apiKey.value.cel` only. The resolved credential. |
| `header` | `map<string, string>` | `apiKey.value.cel` only. The target header's lowercase `name` and original `value`. |
| `result` | string | Audit only: final disposition. A provider parameter that references it is rejected during compilation. |
| `reasons` | `list<string>` | Audit only. Reason codes for the final stream result. |

Audit `when` expressions must return `bool`; an empty `when` is true. Provider `parameters[].cel` may return any JSON-compatible value other than null.

CEL receives ordinary maps, so indexing a missing header, label, query parameter, or input key raises a `no such key` error rather than returning an empty string. Guard membership before indexing, for example, `"content-type" in request.headers && request.headers["content-type"].startsWith("application/json")`. An audit CEL runtime error drops that audit event; a provider-parameter CEL runtime error follows the matched token transformation's `failStrategy`.

`json.decode(string)` parses one JSON value: objects become string-keyed maps, arrays become lists, numbers become doubles, and strings, booleans, and null retain their types. Invalid or empty JSON, including trailing data, raises an evaluation error rather than falling back to the original string.

### CEL regular expressions

Audit conditions, credential provider parameters, and API key header selectors and values support the following CEL functions.

| Expression | Result |
| --- | --- |
| `regex.extract(request.path, '^/v([0-9]+)').orValue('unknown')` | Returns `'1'` for `/v1/chat` and `'unknown'` for `/chat`. Use `.hasValue()` for a boolean condition. |
| `regex.extractAll(request.host, '[^.]+')` | Returns `['api', 'example', 'com']` for `api.example.com`. |
| `regex.replace(request.path, '^/v([0-9]+)/', r'/versions/\1/')` | Maps `/v1/chat` to `/versions/1/chat`. The raw CEL string preserves the backslash in the capture reference. |

The extraction functions accept at most one capture group. With no capture group they return the whole match. Use a fixed pattern and keep the input short when collecting all matches, since the result list grows with the number of matches.

### Go templates

Go templates use `missingkey=zero`. In addition to Go's built-in functions (`index`, `len`, `printf`), EPE exposes this helper allowlist:

| Helpers | Behavior |
| --- | --- |
| `default fallback value` | Uses the fallback for an empty string; both arguments must be strings. |
| `json value` | Serializes a value as JSON. |
| `fromJson value`, `mustFromJson value` | Parses JSON. `fromJson` yields nothing on invalid input; `mustFromJson` aborts rendering. |
| `kindIs kind value` | Tests the Go kind, such as `"map"` or `"string"`. |
| `trim value`, `lower value`, `upper value` | Trims surrounding whitespace or changes case. |
| `contains substring value`, `hasPrefix prefix value`, `hasSuffix suffix value` | Tests string contents or boundaries. |
| `trimPrefix prefix value`, `trimSuffix suffix value` | Removes one matching prefix or suffix. |
| `replace old new value` | Replaces every literal occurrence of `old` with `new`. |
| `splitList separator value`, `join separator list` | Splits a string or joins list elements. |
| `fail message`, `values map`, `first list` | Aborts rendering, extracts map values, or selects the first list element. |

String helpers take the input last for pipelines, for example `{{ .Token | trimPrefix "Bearer " | trim }}`. Unlike CEL map indexing, the `.Request.Header` and `.Request.QueryParam` accessors return `""` when the requested key is absent. `fromJson` yields nothing on invalid input, so guard the result with `kindIs` before treating it as a map or list. The sandbox bearer token is intentionally unavailable.

| Template root | Values |
| --- | --- |
| `headerManipulation.set[].value` | `.Request`, `.Pod`, `.Profile`, `.Rule`, and `.Inputs`. |
| Token transformation `apiKey.value.template` | `.Token`, `.Header.Name`, `.Header.Value`, `.Request`, `.Pod`, `.Profile`, `.Rule`, and lazy `.Inputs`. `.Pod` has `Name`, `Namespace`, `IP`, `Labels`, and `Label key`. |
| Legacy token transformation `apiKey.valueTemplate` | The same context as `apiKey.value.template`; EPE normalizes the legacy single-header form to the same internal rule. |
| Credential-provider parameter `template` | `.Request`, `.Pod`, `.Profile`, `.Rule`, `.Inputs`. `.Request` has `Host`, `Port`, `Path`, `Scheme`, `Method`, `Query`, `Header name`, and `QueryParam name`. |
| Audit webhook URL, headers, and body | The shared roots above plus `.Result`, `.Reasons`, and `.MatchedCriteria`/`.Matched`. Use `{{ join "," .Reasons }}` for comma-separated codes. Matched fields are populated only when the corresponding rule match constrained them. |

Use lower-risk data in audit and provider templates. Rendered values can be transmitted to external providers/webhooks, and the `json` helper serializes its argument rather than redacting it.

## Defaults and validation

The CRD validates required fields, enum values, header-name syntax, lengths, ports, and audit timeout bounds. At collection time, EPE additionally validates selector parsing, rule-match regex compilation, one source per input, audit CEL/template compilation and types, and every rule's action payloads — token transformations included. All of these participate in the last-known-good decision described under [Failure behavior](#failure-behavior).

Notable defaults are priority `1000`, `block.statusCode` `403`, MCP `defaultAction`/`unsupportedVersionAction` `deny`, token type `ApiKey`, token failure strategy `Block`, and token `disabled` `false`. The legacy API-key mode has no CRD default for `targetHeader`; EPE preserves compatibility by falling back to `Authorization` when it is omitted.

## GlobalSecurityProfile differences

`GlobalSecurityProfile` is cluster-scoped, participates in selection for every source namespace, and has an empty profile namespace in templates/CEL/audit. Because it has no own namespace, any ConfigMap input must specify one, and a Secret credential reference without a namespace falls back to each selected Pod's namespace. The actions, matching, priority, audit, and validation rules are otherwise the same as `SecurityProfile`.

## See also

- [Request context](epe-request-context.md)
- [Credential provider contract](credential-provider.md)
- [Configure a TrafficPolicy](../tasks/configure-traffic-policy.md)
- [SecurityProfile API reference](security-profile-api.md)

## Validation status

agentiod reports `Accepted` and `ResolvedRefs` using the existing status fields.
See [Policy validation status](../components/securityprofile-status.md) for
condition meanings, reference scope and the distinction from data-plane loading.
