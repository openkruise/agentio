# Configure additional external processors

Use `additionalExtProcs` to run an Envoy gRPC processor after the primary processor on a native Agentio Envoy egress gateway. Start with a plaintext HTTP request to verify the processor. Then use SNI traffic policy to select which HTTPS connections the gateway decrypts.

## Before you begin

- Route traffic from a test workload through the native Envoy egress gateway and allow the test destinations in its traffic policy. [Route traffic through an egress gateway](route-traffic-through-egress-gateway.md)
- Deploy the [class-marker example](../development/additional-ext-proc-server.md#connect-the-gateway) as a Service on port 9002 in `agentio-system`. It reads `x-traffic-class` and sets `x-processed-class` on the response. Choose test origins that leave `x-processed-class` unset.
- Configure the MITM signing CA and make the workload trust it before testing HTTPS inspection. If you enable CA injection for this task, recreate the test Pod to pick up the trust bundle. [TLS termination](../reference/agentio-configuration.md#tls-termination-for-https-inspection) · [Configure client CA trust](configure-client-ca-trust.md)

## Attach a processor and verify HTTP

Save the following as `ext-proc-values.yaml`. The chart creates the primary processor entry for managed EPE. If the gateway already uses a different primary processor, retain that configuration and add the list under `agentiod.config.values`. Include any existing entries in their intended order because the values replace the list.

```yaml
epe:
  mode: managed
agentiod:
  config:
    values:
      additionalExtProcs:
        - name: class-marker
          serviceRef:
            namespace: agentio-system
            name: class-marker
          port: 9002
          request:
            headerMode: SEND
          response:
            headerMode: SEND
```

From the Agentio repository root, apply the values to your release. Adjust the release name and namespace to match your installation.

```sh
helm upgrade agentio manifests/charts/agentio -n agentio-system \
  --reuse-values -f ext-proc-values.yaml --wait
```

From the test Pod, send an HTTP request to an allowed origin through the gateway. Replace the example hostname here and in the HTTPS examples with names that resolve in your environment.

```sh
curl -sS -D - -o /dev/null -H 'x-traffic-class: preview' http://api.example.test/
```

Expect the response header `x-processed-class: preview`. Once the primary EPE continues the HTTP request, the additional processor can mark its response. The HTTPS examples below use the same processor.

## Terminate HTTPS for one host and pass another through

With SNI traffic policy enabled, a rule in a `SecurityProfile` that selects the calling workload and matches HTTPS can select TLS termination. The gateway matches the ClientHello SNI and original destination port. An HTTPS-capable rule includes `https` in `schemes` or omits `schemes`. Use the required `actions` field with an empty object to select termination without adding an HTTP action. The remaining HTTP and TCP policies still apply. [TLS connection actions](../reference/security-profile.md#tls-connection-actions)

This profile applies to Pods labeled `app: extproc-demo` in `agentio-demo`. It terminates TLS for `api.example.test:443` and passes TLS through to `registry.example.test:443`. Use a test workload for which these rules can make the connection decision. Earlier profile decisions and gateway `tlsTermination.excludeHosts` can change the outcome.

```yaml
apiVersion: agents.kruise.io/v1alpha1
kind: SecurityProfile
metadata:
  name: extproc-demo
  namespace: agentio-demo
spec:
  selector:
    matchLabels:
      app: extproc-demo
  rules:
    - name: pass-registry-through
      match:
        - domains: [registry.example.test]
          ports: [443]
      actions:
        tls:
          action: Passthrough
    - name: inspect-api
      match:
        - domains: [api.example.test]
          schemes: [https]
          ports: [443]
      actions: {}
```

Save the profile as `extproc-demo-profile.yaml` and apply it.

```sh
kubectl apply -f extproc-demo-profile.yaml
```

If you are switching an existing gateway from static TLS selection, first add HTTPS rules for the hosts you already inspect through `tlsTermination.includeHosts`. Then add `enableSNITrafficPolicy: true` under `agentiod` in `ext-proc-values.yaml` and repeat the Helm upgrade. If SNI traffic policy is already enabled, the profile update is enough to select these hosts.

Run these requests from the selected Pod. Choose HTTPS origins with certificates trusted by the gateway and the Pod.

```sh
for host in api.example.test registry.example.test status.other.test; do
  printf '\n%s\n' "$host"
  curl -sS -D - -o /dev/null --max-time 10 \
    -H 'x-traffic-class: preview' "https://${host}/"
done
```

| Host | Gateway behavior | Expected processor result |
| --- | --- | --- |
| `api.example.test` | Terminates TLS and runs the HTTP filters. | When the primary EPE continues the request, the response includes `x-processed-class: preview`. |
| `registry.example.test` | Matches explicit TLS passthrough. | The response has no `x-processed-class` header. |
| `status.other.test` | Matches neither SNI rule. TCP policies decide whether to forward the encrypted connection or reject it. | The processor is skipped. If the connection is allowed, the response has no `x-processed-class` header. |

The profile selects which HTTPS traffic reaches the HTTP chain. Every additional processor on that chain can receive plaintext HTTP and other HTTPS that the gateway terminates. HTTP paths and methods are evaluated after decryption.

## Inspect a wildcard domain with a passthrough exception

To inspect a group of subdomains, replace the `inspect-api` rule in the same profile with the following rule. Keep `pass-registry-through` ahead of it. The exact exception matches first, so registry traffic stays encrypted while `api.example.test` and other matching subdomains enter the HTTP chain.

```yaml
- name: inspect-example-subdomains
  match:
    - domains: ["*.example.test"]
      schemes: [https]
      ports: [443]
  actions: {}
```

## Deny an unmatched destination by IP and port

To observe a TCP denial, use a distinct destination address for `status.other.test`. Add the following `tcpRules` entry under `spec` in the example profile, preserving its `selector` and `rules`. Replace `192.0.2.30/32` with the address of that test origin.

```yaml
tcpRules:
  - name: deny-status-origin
    match:
      - cidrs: ["192.0.2.30/32"]
        ports: [443]
    action: Deny
```

Apply the updated profile and repeat the requests. The unmatched request to `status.other.test` should fail at the connection stage. Keep the example IP distinct from the inspected origin. The TCP rule can also deny a decrypted HTTP request if its forwarding destination matches the IP and port.

## Connect an external processor with mutual TLS

To use a processor outside the cluster, add this entry to `additionalExtProcs` in the central AgentioConfig. Use `agentiod.config.values` in Helm or ConfigMap `data.config`. The server must support gRPC over TLS 1.3 and trust the issuer of the gateway's client certificate.

```yaml
additionalExtProcs:
  - name: external-inspector
    service: processor.example.test
    port: 443
    tls:
      mode: MUTUAL
      serverName: processor.example.test
      clientCertificate:
        secretRef:
          name: processor-client
      trustBundle:
        configMapRef:
          name: processor-ca
          namespace: security-system
```

The example reads the client certificate and key from `tls.crt` and `tls.key` in the agentiod root namespace. It reads the server CA bundle from `ca.crt` in the named ConfigMap in `security-system`. Use `trustBundle.secretRef` for a CA bundle stored in a Secret. This TLS configuration protects the gateway-to-processor connection. The workload's HTTPS connection still follows the SNI selection and MITM trust setup above. [Dedicated client certificate](../reference/agentio-configuration.md#use-a-dedicated-client-certificate)

Repeat the HTTPS request to a host selected for termination and confirm the external processor authenticated the expected gateway client certificate.

## Troubleshoot a missing response marker

1. Confirm the test Pod routes through the intended gateway and that the plaintext HTTP example reaches the processor. Check for an effective primary provider. A per-gateway `extProc: {}` disables the entire chain.
2. If the problem only affects HTTPS, verify the calling Pod's labels, the ClientHello SNI, and the destination port. Check for earlier passthrough or deny decisions and matches in `tlsTermination.excludeHosts`. With SNI traffic policy enabled, choose HTTPS hosts in `SecurityProfile`. The static `tlsTermination.includeHosts` list applies when SNI traffic policy is disabled. If the selected connection fails at the TLS handshake, verify the workload trusts the MITM CA.
3. If HTTPS reaches the HTTP chain, verify that the primary processor continues the request, that the additional processor has ready endpoints, and that `response.headerMode` is `SEND` for the marker example.
