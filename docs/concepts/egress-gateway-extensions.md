# Egress gateway extensions

Agentio's Envoy egress gateway and its Egress Policy Enforcer (EPE) can call external services to inspect or modify HTTP traffic, including HTTPS traffic after TLS termination. Both extensions can modify headers or return a local response.

## Choose a traffic processor

Choose **HTTPCallout** when you want to use an HTTP handler or an HTTP-triggered function and make a decision from the headers and optional buffered body in one POST. For example, a webhook can inspect a small upload and return a verdict immediately.

Choose **Additional ext proc** when you already have an Envoy gRPC processor, need to inspect large bodies as they stream, or want to keep request and response state in one handler. For example, an upload scanner can decide from the request headers whether to inspect the body, then use the scan result to add a header when the upstream response arrives.

| Question | HTTPCallout | Additional ext proc |
| --- | --- | --- |
| What does my service implement? | An HTTP endpoint that reads a JSON `Invocation` and returns HTTP 200 with a JSON `Decision`. | Envoy's gRPC `ExternalProcessor.Process` method. |
| Where do I configure it? | Register `extensionProviders[].httpCallout` in `AgentioConfig` and reference it from a profile rule's `actions.httpCallout`. | Add the processor to `AgentioConfig.additionalExtProcs`. |
| How does the service receive the body? | The rule enables buffering per direction. The limit is 1 MiB by default and up to 8 MiB per direction. Larger bodies trigger the rule's `failStrategy`. | Envoy initially sends request headers by default. After seeing the headers, the processor can use `mode_override` to subscribe to buffered or streamed body events. |

For each matched HTTPCallout rule, EPE sends a separate POST for each enabled direction that the exchange reaches. The outer `X-Request-ID` HTTP header correlates callout POSTs with the request. If multiple rules match, the webhook can receive multiple request or response invocations with that ID. With Additional ext proc, events for the exchange arrive on the same bidirectional gRPC stream.

### Traffic selection and visibility

A `SecurityProfile` or `GlobalSecurityProfile` selects workloads and matches HTTP requests by criteria such as domain and path. For example, a rule can call an upload scanner only when a workload labeled `app=writer` sends a request to `/upload` on a selected host. The rule controls which headers and bodies the service receives.

Envoy attaches `additionalExtProcs` to the inspected HTTP chain on gateways with an effective primary processor. A domain or workload check inside the gRPC service runs after Envoy has already called it. With EPE as the primary processor and `[A, B]` configured, the two directions run the filters in opposite orders.

- Request `EPE → A → B → upstream`.
- Response `upstream → B → A → EPE`. Response headers are skipped by default. Set `response.headerMode: SEND` on each processor that should receive them.

On the request path, additional processors can see changes already applied by EPE, including injected credentials. An HTTPCallout inside EPE reads the headers EPE received for that direction. If a preceding `headerManipulation` action sets `x-tenant`, the webhook still reads the original headers. The additional processor sees the new value when EPE forwards the request. [Additional external processor configuration](../reference/agentio-configuration.md#additional-external-processors)

## Connect an extension service

- [Develop an additional external processor](../development/additional-ext-proc-server.md)
- [Develop an HTTPCallout server](../development/httpcallout-server.md)
- [Evaluate OpenShell REST policies with HTTPCallout](../integrations/openshell.md)
