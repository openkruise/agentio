# Egress gateway extensions

Agentio's Envoy egress gateway and its Egress Policy Enforcer (EPE) can call external services for traffic processing and credential retrieval. These extensions apply to HTTP that the gateway inspects, including HTTPS after TLS termination.

## Supported extensions

| Extension | Configuration | What the service does |
| --- | --- | --- |
| Additional external processor | Register it in `AgentioConfig.additionalExtProcs`. Envoy calls it after the primary processor on the request path. | Inspect or modify requests and responses, or return an immediate response, using Envoy's gRPC ext_proc API. |
| HTTPCallout | Register an `extensionProviders[].httpCallout` endpoint in `AgentioConfig`. EPE calls it when a profile rule reaches its `actions.httpCallout` action. | Inspect or modify one direction of an HTTP exchange, or return an immediate response, through an HTTP webhook. |
| Custom credential provider | Register an `extensionProviders[].credentialProvider` endpoint in `AgentioConfig`. EPE calls it as needed when a `tokenTransformation` action uses `credentialRef.credentialProvider`. | Resolve credentials for a Sandbox identity. For example, return an API key for that Sandbox's SaaS account. EPE caches credentials and uses them to inject a header or sign the upstream request. |

## Choose a traffic processor

| Question | HTTPCallout | Additional external processor |
| --- | --- | --- |
| What do I deploy? | An HTTP handler, including an HTTP-triggered function. It reads a JSON `Invocation` and returns a JSON `Decision`. | A gRPC server that implements Envoy's `ExternalProcessor.Process` method. You can reuse an existing Envoy ext_proc server. |
| How do I use data from earlier events? | EPE sends one POST per enabled direction, with the selected headers and body together. If response processing depends on the request, use the outer `X-Request-ID` to correlate the two POSTs. | Events for the same HTTP exchange arrive on one bidirectional gRPC stream. Keep the state in the `Process` handler. |
| Who decides whether to read the body? | The profile rule selects the directions and whether EPE buffers their bodies. The webhook runs after buffering when a body is enabled. | Envoy sends request headers by default. The processor can use `mode_override` to request body processing after seeing the headers and can process streamed chunks. |

An upload scanner can read `Content-Type` and scan the buffered bytes in one HTTPCallout invocation. The function can return its verdict directly. If the scanner needs the upload's verdict to modify the upstream response, an additional external processor can keep that verdict in the same gRPC handler.

### Traffic selection and visibility

A `SecurityProfile` or `GlobalSecurityProfile` selects workloads and matches HTTP requests by criteria such as domain and path. EPE calls the webhook when the matched rule reaches its `httpCallout` action. The rule controls which ordinary headers and bodies the service receives.

Envoy attaches `additionalExtProcs` to the inspected HTTP chain on gateways with an effective primary processor. A domain or workload check inside the gRPC service runs after Envoy has already called it. On the request path, the additional processor can see changes made by EPE, including injected credentials. [Additional external processor configuration](../reference/agentio-configuration.md#additional-external-processors)

## Connect an extension service

- [Develop an additional external processor](../development/additional-ext-proc-server.md)
- [Develop an HTTPCallout server](../development/httpcallout-server.md)
- [Implement the credential provider contract](../reference/credential-provider.md) and configure [outbound credential transformation](../tasks/transform-outbound-credentials.md).
