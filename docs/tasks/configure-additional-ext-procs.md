# Configure additional external processors

Use `additionalExtProcs` to run an Envoy gRPC processor after the primary processor on a native Agentio Envoy egress gateway. Start with a plaintext HTTP request to verify the processor. Then use SNI traffic policy to select which HTTPS connections the gateway decrypts.

## Before you begin

- Route traffic from a test workload through the native Envoy egress gateway and allow the test destinations in its traffic policy. [Route traffic through an egress gateway](route-traffic-through-egress-gateway.md)
- Build the [class-marker example](../development/additional-ext-proc-server.md#connect-the-gateway) and deploy its plaintext demo on port 9002 in `agentio-system`. It reads `x-traffic-class` and sets `x-processed-class` on the response. Choose test origins that leave `x-processed-class` unset.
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

## Trace a request through the processor chain

Use the gateway access log to find which processor applied a change or timed out. For HTTPS requests, start with the [routing and termination checks](#troubleshoot-a-missing-response-marker) if the gateway log has no additional processor state.

### Include processor state in gateway logs

Set `accessLogFormat` on the matching `egressGateways` entry in AgentioConfig. To apply the fragment through Helm, put it under `agentiod.config.values` and include the other gateway entries. Replace `a` and `b` in the filter state keys with the names from `additionalExtProcs`. The `json` map defines the entire access-log format. Include any other fields your log consumers need. [Access-log format](../reference/agentio-configuration.md#access-log-format)

```yaml
egressGateways:
  - name: agentio-egress
    namespace: agentio-system
    accessLogFormat:
      json:
        request_id: "%REQ(X-REQUEST-ID)%"
        method: "%REQ(:METHOD)%"
        path: "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"
        duration: "%DURATION%"
        upstream_address: "%UPSTREAM_REMOTE_ADDRESS%"
        response_code: "%RESPONSE_CODE%"
        response_code_details: "%RESPONSE_CODE_DETAILS%"
        primary: "%FILTER_STATE(envoy.filters.http.ext_proc:TYPED)%"
        ext_proc_a: "%FILTER_STATE(agentio.additional-ext-proc.a:TYPED)%"
        ext_proc_b: "%FILTER_STATE(agentio.additional-ext-proc.b:TYPED)%"
```

### Follow one request ID

Set `request_id` to the ID of the request you want to investigate. If the gateway has multiple replicas, read from the gateway Pod that served the request or search your log store.

```sh
request_id=24f16a5a-8f5f-46c3-99d6-5350164c5f6c
kubectl -n agentio-system logs deploy/agentio-egress -c agentio-proxy |
  jq -Rc --arg id "$request_id" 'fromjson? | objects | select(.request_id == $id)'
```

In this example, processor `a` rewrites a request header. Processor `b` has `messageTimeout: 250ms` and `failureModeAllow: true`. The gateway waited about 250 ms for `b`, then forwarded the request and logged the origin's HTTP 200 response. The gateway log excerpt shows each processor's result.

```json
{
  "request_id": "24f16a5a-8f5f-46c3-99d6-5350164c5f6c",
  "response_code": 200,
  "response_code_details": "via_upstream",
  "primary": {
    "request_header_call_status": 0
  },
  "ext_proc_a": {
    "request_header_call_status": 0,
    "request_header_processing_effect": 1
  },
  "ext_proc_b": {
    "request_header_call_status": 4,
    "request_header_latency_us": 250645,
    "failed_open": true
  }
}
```

For `a`, `request_header_processing_effect: 1` indicates an applied change. For `b`, gRPC status `4` means `DEADLINE_EXCEEDED`, and `failed_open: true` records that the gateway continued after the timeout.

To identify the header, look up the same ID in the processor logs. The test processors record the `x-request-id` they receive in `RequestHeaders` along with their operation. The excerpts show `a`'s mutation, `b` seeing the updated value, and the origin receiving the same value.

```jsonl
{"request_id":"24f16a5a-8f5f-46c3-99d6-5350164c5f6c","processor":"a","event":"sent_header_mutation","header":"x-lab-processor-a","header_before":"before-a","header_after":"applied-by-a"}
{"request_id":"24f16a5a-8f5f-46c3-99d6-5350164c5f6c","processor":"b","event":"withholding_response","header":"x-lab-processor-a","header_before":"applied-by-a","planned_wait_ms":2000}
{"request_id":"24f16a5a-8f5f-46c3-99d6-5350164c5f6c","event":"received_request","header":"x-lab-processor-a","header_value":"applied-by-a"}
```

### Check for repeated timeouts

Add the following expression to the gateway's existing statistics inclusion rules and roll out the gateway with the updated bootstrap settings. [Gateway agent configuration](../reference/gateway-agent-configuration.md)

```yaml
egressGateway:
  agentConfig:
    statsMatcher:
      inclusionRegexps:
        - '.*\.ext_proc\..*'
```

Read the per-processor counters from the gateway Pod.

```sh
kubectl -n agentio-system exec deploy/agentio-egress -c agentio-proxy -- \
  gateway-agent request GET '/stats?filter=ext_proc' |
  grep -E 'agentio\.additional-ext-proc\.b\.(message_timeouts|failure_mode_allowed):'
```

In the example, `message_timeouts` and `failure_mode_allowed` each increased by one for `b`. Compare the change over time on the gateway Pods to see which processor is repeatedly timing out.
