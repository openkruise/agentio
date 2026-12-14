<p align="center">
  <img src="logo/concepts/shared-chart.svg" alt="Agentio logo" width="180">
</p>

<p align="center">
  <strong><em>Secure every agent's Kruise.</em></strong>
</p>

## What Is Agentio?

Agentio is a traffic security control system for agents, sandboxes, and other untrusted or compromise-prone workloads.

Agentio combines ztunnel traffic interception with Envoy egress gateways and a control plane focused on agent traffic governance. It provides:

- **Zero Trust Security** — no implicit trust for any agent or workload; every request is authenticated, authorized, and policy-checked.
- **Traffic Control** — fine-grained governance over Inbound/Outbound traffic, enabling precise access control and policy enforcement.
- **Observability** — Provides metrics, distributed tracing, and access logging for all agent traffic, enabling real-time monitoring, auditing, and security analysis.

## Why Not Just Istio?

**Agentio is built on Istio but diverges from Istio.**

Istio was designed for a world of trusted microservices — where the challenge is routing, resilience, and observability across known, well-behaved services. Its policies are largely server-side oriented: services expose endpoints, and the mesh governs how traffic flows *between* them.

Agent workloads break this assumption. An agent may execute arbitrary code, call unpredictable external services, or be compromised entirely — the risk isn't just *between* services, but *at the agent itself*. What matters most is not how traffic flows between two trusted parties, but whether the agent's inbound and outbound traffic can be trusted at all.

Agentio is built on Istio, but shifts the center of gravity from the server to the client — from governing service-to-service communication, to governing what a single, potentially untrusted agent sends and receives. It's a different question, and it demands a different design.

For a detailed comparison, see [Why not just Istio?](docs/concepts/why-not-just-istio.md).

## Quick Start

Install Agentio, enroll a workload, and apply your first traffic policy with the [getting started guide](docs/getting-started.md).

Inspect the policies published for a Pod and its bound Sandboxes and trace an HTTP request using the [read-only policy workbench](docs/design/policy-admin-workbench.md).

Connect a gRPC external processor or an HTTP webhook to process outbound traffic. See [Egress gateway extensions](docs/concepts/egress-gateway-extensions.md).

## Performance

See the [performance reports](docs/performance/README.md) for measured results, test conditions, and guidance on publishing a benchmark.

## License & Attribution

Agentio is licensed under the [Apache License 2.0](LICENSE). Copyright 2026 The Kruise Authors.
