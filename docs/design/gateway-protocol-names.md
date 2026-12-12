# Gateway protocol names

> Design note. Internal `filter_state` keys, filter-name prefixes, and log-expression names used by Agentio egress gateways. Operators writing custom CEL expressions, access-log formats, or Envoy patches use these names; the rest is implementation detail.

## Gateway names

`agentio-egress` gateways capture TLS termination SNI in `agentio.tls.outer_sni`, log policy denials from `agentio.egress.denial_reason`, and store CONNECT authority in `agentio.connect.authority`. CONNECT filter instances use the `agentio.` prefix.

Workload, peer, route, and SNI-policy fields retain their existing `agentio.*` names. Sandbox context retains `agentio.sandbox.id` and `sandbox.token`. Gateways pass the verified WDS resource name in `agentio.workload.uid`, along with its name and namespace. Porter publishes that resource name as `agentio.workload.resource_name` in dynamic metadata and the certified immutable identity as the optional `agentio.workload.uid` metadata field (`workload/<registry>/<escaped-source-uid>`). Gateways map the metadata resource name to the internal Workload UID attribute used by EPE. Porter does not pass labels.

Sandbox identity is captured from the CONNECT header `x-agentio-sandbox-id` into
`agentio.sandbox.id` and forwarded to Porter and EPE under that filter-state key.
Upgrade the sending ztunnel and receiving gateway together; custom filter-state
references must use `agentio.sandbox.id` as well.

EPE obtains metadata and SecurityProfile references from WDS.

Configured ext_proc attribute names are passed through unchanged. Additional ext_proc filters, clusters, and statistics retain `agentio.additional-ext-proc.<name>`.

## Migrating from proxyv2

Update custom CEL expressions, log formats and GatewayPatch targets before
[replacing old gateways](../reference/agentio-configuration.md#gateway-configuration-migration).

| Old filter state | Current filter state |
| --- | --- |
| `io.kruise.outer_sni` | `agentio.tls.outer_sni` |
| `io.kruise.egress_denial_reason` | `agentio.egress.denial_reason` |
| `io.istio.connect_authority` | `agentio.connect.authority` |
