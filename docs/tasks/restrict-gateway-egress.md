# Restrict egress from an Envoy gateway

Use a Kubernetes NetworkPolicy to limit the connections that gateway Pods can open. This works on the existing Pod network when the network plugin enforces egress policies. It requires no dedicated subnet or security group for the gateway.

The policy covers all workloads that share the selected gateway. Configure [routing](route-traffic-through-egress-gateway.md) and direct workload egress separately. Keep per-workload access rules in [SecurityProfile](../reference/security-profile.md).

## Choose the policy owner

- **Helm-managed gateway**. Use `egressGateway.networkPolicy.egress` in the release values. The chart selects its gateway Pods in the release namespace. Both directions default to off. The existing `egressGateway.networkPolicy.enabled` switch controls ingress only.
- **Gateway API**. Keep a separate NetworkPolicy with each user-owned Gateway. Select its Pods in the Gateway namespace by `gateway.networking.k8s.io/gateway-name`. The Helm switch has no effect on controller-created gateways.

## Configure the Helm-managed gateway

Start with [gateway-egress-values.yaml](../../manifests/charts/examples/gateway-egress-values.yaml). It allows cluster DNS and IPv4 HTTP and HTTPS outside the listed ranges. Review the destinations before installing it.

| Connection | How to configure it |
| --- | --- |
| xDS and certificates | Helm allows TCP 15012 to this release's `agentiod` Pods. With `agentiod.policyPool.enabled`, it selects the policy pool instead. |
| Managed EPE | Helm allows TCP to the managed EPE Pods on `epe.service.grpcPort` (default 9002). |
| DNS | Check the gateway's resolver and the DNS backend labels. The example selects CoreDNS Pods in `kube-system` on UDP and TCP 53. For NodeLocal DNS or managed DNS, use the resolver paths supported by your network plugin. |
| External EPE and other dependencies | Add the actual destination and port for each service the gateway contacts. Include any custom control plane or certificate endpoints. |
| Business traffic | Adjust the example's TCP ports and exclusions for your Pod, Service, private, peered and provider networks. Add explicit rules for approved internal services. Configure IPv6 separately if needed. |

Supply DNS and business destinations as Kubernetes `NetworkPolicyEgressRule` entries in `additionalRules`. Helm requires a nonempty list when enabled. It cannot verify that your DNS rule matches. Use stable Pod and namespace selectors for in-cluster backends. Check how your plugin handles Service address translation.

[Kubernetes NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) combine all matching allow rules. An `ipBlock.except` entry only removes addresses from that rule. Another matching rule or policy can still grant access. An empty rule (`{}`) allows all egress.

Save the reviewed example as `gateway-egress.yaml`. Render it with the complete values for your release. Helm replaces lists when merging values files, so retain all required entries in the final list.

```bash
helm template agentio manifests/charts/agentio -n agentio-system \
  -f values-prod.yaml -f gateway-egress.yaml \
  --show-only templates/gateway/networkpolicy.yaml
```

Apply the same files with your usual Helm upgrade process. For an [embedded sandbox-manager installation](../../manifests/charts/OPENKRUISE.md), nest the settings under `agentio` in the manager values.

## Configure a Gateway API gateway

For the [example Gateway](../../manifests/charts/examples/egress-gateway.yaml), the following policy assumes the default `agentio` release in the same namespace, no separate policy pool and EPE disabled. It allows DNS, control traffic and HTTPS to one example application. Replace the application selector and port with your upstream's Pod labels and destination port. Include any other dependencies from the table before applying.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agentio-api-egress
  namespace: agentio-system
spec:
  podSelector:
    matchLabels:
      gateway.networking.k8s.io/gateway-name: agentio-api-egress
  policyTypes: [Egress]
  egress:
    - to:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: agentiod
              app.kubernetes.io/instance: agentio
      ports: [{protocol: TCP, port: 15012}]
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: kube-system}
          podSelector:
            matchLabels: {k8s-app: kube-dns}
      ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: apps}
          podSelector:
            matchLabels: {app: catalog}
      ports: [{protocol: TCP, port: 443}]
```

## Protect instance metadata

For Agentio's Envoy gateways, configure [egress authorization](../reference/agentio-configuration.md#egress-authorization) to block metadata at the final upstream destination. This setting applies across gateways using the configuration. Preserve existing denied CIDRs when updating the list. For example, on Alibaba Cloud add the metadata address to your release values.

```yaml
agentiod:
  config:
    values:
      egressAuthorization:
        deniedCIDRs:
          - 100.100.100.200/32
```

## Verify the rollout

1. Check that the policy selects all intended gateway replicas. Review other egress policies selecting those Pods.
2. Confirm that new gateway Pods become ready, receive xDS updates and connect to EPE when configured.
3. From a test workload routed through this gateway, open fresh connections to an allowed hostname and an excluded internal test service. Confirm DNS and the allowed response, then check the gateway and network plugin logs to attribute the blocked connection. A timeout alone does not identify the enforcing policy.
4. To roll back, restore the prior release values or standalone policy. Removing the last egress policy selecting a Pod leaves its egress unrestricted by Kubernetes NetworkPolicy.
