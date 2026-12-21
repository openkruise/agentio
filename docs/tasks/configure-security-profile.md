# Configure a SecurityProfile

This task configures a namespaced `SecurityProfile` for HTTP traffic that already routes through an Agentio egress gateway and the Egress Policy Enforcer (EPE). Use a `SecurityProfile` for policy owned by one namespace; use a `GlobalSecurityProfile` only when a platform team must apply the same L7 control across namespaces.

## Before you begin

Complete [Get started with EPE](../getting-started/epe.md), including the egress-gateway route. EPE does not run for the direct passthrough path.

Set the namespace and calling workload label for the examples:

```console
$ export AGENTIO_EPE_NAMESPACE=agentio-system
$ export AGENTIO_PROFILE_NAMESPACE=agentio-demo
$ export AGENTIO_PROFILE_WORKLOAD_LABEL=curl
```

Confirm the selected workload exists:

```console
$ kubectl get pods \
    --namespace "$AGENTIO_PROFILE_NAMESPACE" \
    --selector "app=$AGENTIO_PROFILE_WORKLOAD_LABEL"
```

## Select traffic and choose match conditions

`spec.selector` selects calling Pods, not the external service. A namespaced profile can select only Pods in its own namespace; an empty selector selects every Pod in that namespace. Use narrow labels where possible.

Each HTTP rule in `spec.rules` requires `domains`; add `paths`, `methods`, `ports`, `schemes`, `headers`, or `queryParams` to further restrict it. Match semantics are documented in the [SecurityProfile reference](../reference/security-profile.md#rule-structure-and-matching).

To allow or deny gateway destinations by IP address and port, use `spec.tcpRules`. See the [TCP destination rule examples](../reference/security-profile.md#tcp-destination-rules).

A terminal action ends rule evaluation. `block` returns a local response. `proxy` and `bypass` preserve earlier changes and pending body checks before forwarding. A non-terminal action applies its mutation and lets the request continue.

## Apply a non-terminal transformation

The following manifest stores a demonstration API key and applies a non-terminal token transformation. The transformation replaces the outbound `Authorization` header for matching requests, then lets later rules and the upstream request continue. The Secret must be in the EPE system namespace (`AGENTIO_EPE_NAMESPACE`) and use the `apiKey` data key.

```console
$ kubectl apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: epe-demo-api-key
  namespace: ${AGENTIO_EPE_NAMESPACE}
type: Opaque
stringData:
  apiKey: demo-api-key
---
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: inject-epe-demo-api-key
  namespace: ${AGENTIO_PROFILE_NAMESPACE}
spec:
  selector:
    matchLabels:
      app: ${AGENTIO_PROFILE_WORKLOAD_LABEL}
  rules:
  - name: inject-api-key-for-example
    match:
    - domains:
      - www.example.com
      paths:
      - type: Prefix
        value: /api/
    actions:
      tokenTransformation:
        credentialRef:
          secret:
            name: epe-demo-api-key
            namespace: ${AGENTIO_EPE_NAMESPACE}
        apiKey:
          targetHeaders:
            names:
            - Authorization
          value:
            template: 'Bearer {{ .Token }}'
EOF
```

This example uses a non-production credential. In production, restrict the selector and match conditions and choose `failStrategy` deliberately: `Allow` and `Ignore` forward the request without the transformation, which can disclose the workload's original credentials to the upstream.

## Add a terminal rule

Apply a separate terminal rule to block a path. A block returns the configured response without forwarding upstream:

```console
$ kubectl apply -f - <<EOF
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: block-epe-demo-path
  namespace: ${AGENTIO_PROFILE_NAMESPACE}
spec:
  selector:
    matchLabels:
      app: ${AGENTIO_PROFILE_WORKLOAD_LABEL}
  rules:
  - name: block-sensitive-path
    match:
    - domains:
      - www.example.com
      paths:
      - type: Exact
        value: /epe-denied
    actions:
      block:
        statusCode: 403
        body: request blocked by SecurityProfile
EOF
```

Use `bypass: true` instead of `block` only when the request must skip all remaining EPE actions and rules. Bypass preserves mutations from actions that have already run, so it is not a general-purpose allow rule.

## Order profiles and rules deliberately

Set an explicit `priority` when multiple profiles can select the same workload, especially when a `GlobalSecurityProfile` and a namespaced profile overlap. EPE evaluates lower numbers first and uses creation time, name, and namespace to break ties.

For HTTP requests, EPE runs each profile's matching HTTP rules in manifest order. A broad match alone does not stop evaluation. Unless a terminal HTTP action ends evaluation, EPE checks that profile's TCP rules next. A matching TCP `Allow` or `Deny` skips all later profiles, including their HTTP rules.

If a request needs a header change before a TCP `Allow`, put the header rule in the same profile or one with a lower priority number. Keep terminal HTTP actions in separate, later rules. See [profile precedence](../reference/security-profile.md#scope-selection-and-precedence) for an example.

## Verify the profile

Check that Kubernetes accepted both profiles:

```console
$ kubectl get securityprofiles \
    --namespace "$AGENTIO_PROFILE_NAMESPACE"
```

Then verify the terminal decision with a gateway-routed request from the selected workload. The command must return a `403` and the configured response body:

```console
$ AGENTIO_PROFILE_POD=$(kubectl get pod \
    --namespace "$AGENTIO_PROFILE_NAMESPACE" \
    --selector "app=$AGENTIO_PROFILE_WORKLOAD_LABEL" \
    --output jsonpath='{.items[0].metadata.name}')

$ kubectl exec "$AGENTIO_PROFILE_POD" \
    --namespace "$AGENTIO_PROFILE_NAMESPACE" \
    --container curl -- \
    curl --silent --show-error --include http://www.example.com/epe-denied
```

If the request reaches the upstream service, first verify that the host uses the egress gateway rather than direct passthrough, then check the EPE Deployment logs and the workload's labels. A profile resource appearing in `kubectl get` does not by itself prove that its compiled version is enforcing.

## Allow selected domains and deny other gateway traffic

This standalone example selects Pods labeled `app: restricted-client` in `agentio-demo`. Route all of their outbound TCP traffic through the native egress gateway before using the allowlist. The workload's TrafficPolicy must permit that path. For the outcomes below, assume this is the only matching profile and the gateway permits the upstream addresses.

```yaml
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: domain-allowlist
  namespace: agentio-demo
spec:
  selector:
    matchLabels:
      app: restricted-client
  rules:
  - name: allow-http
    match:
    - domains: ["api.example.com", "*.packages.example.org"]
      schemes: [http]
      ports: [80]
    actions:
      bypass: true
  - name: allow-tls
    match:
    - domains: ["api.example.com", "*.packages.example.org"]
      ports: [443]
    actions:
      tls:
        action: Passthrough
  tcpRules:
  - name: deny-rest
    match: [{}]
    action: Deny
```

| Gateway traffic | Expected result |
| --- | --- |
| HTTP to `api.example.com:80` | The Host matches. HTTP bypass ends profile evaluation. |
| TLS with SNI `repo.packages.example.org` on port 443 | The wildcard matches. The gateway forwards the encrypted connection. |
| HTTP to `packages.example.org:80` | The wildcard matches subdomains only. The TCP catch-all denies forwarding. |
| Raw TCP to `192.0.2.10:5432` | The TCP catch-all denies forwarding, as it would for an IPv6 destination. |

TLS passthrough allows any TLS application protocol matching that SNI and port. To restrict HTTPS by path or method, select TLS termination for the host, configure client CA trust, and apply HTTP rules to the decrypted request. For a subnet that must be blocked even when a profile allows a domain, configure the native gateway's [destination restrictions](../design/egress-gateway-protocol-and-dfp.md#destination-restrictions).

## Clean up

Remove the demonstration resources:

```console
$ kubectl delete securityprofile inject-epe-demo-api-key block-epe-demo-path \
    --namespace "$AGENTIO_PROFILE_NAMESPACE"

$ kubectl delete secret epe-demo-api-key \
    --namespace "$AGENTIO_EPE_NAMESPACE"
```

## See also

- [Egress Policy Enforcer overview](../concepts/epe-overview.md)
- [EPE policy evaluation](../concepts/epe-policy-evaluation.md)
- [SecurityProfile API reference](../reference/security-profile-api.md)
