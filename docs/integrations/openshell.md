# Evaluate OpenShell REST policies with HTTPCallout

A reporting job needs `GET /team-a/weekly`. The same HTTPS host also serves monthly reports, other teams' data and writes. If the rules are fixed, a [SecurityProfile](../reference/security-profile.md) can enforce them directly. Use an [HTTPCallout](../reference/security-profile.md#http-callouts) when another service already manages the policy for each sandbox.

This local example uses OpenShell's network and REST evaluators as that service. Agentio selects the traffic and keeps the final say over requests that the service allows.

```mermaid
sequenceDiagram
    participant Client as Reporter
    participant Envoy
    participant EPE
    participant Adapter as OpenShell adapter
    participant Origin as Reports API
    Client->>Envoy: HTTPS request
    Envoy->>EPE: Request headers and sandbox metadata
    opt Matching SecurityProfile
        EPE->>Adapter: HTTPCallout with subject and request metadata
        Adapter->>Adapter: Select policy, check endpoint and REST operation
        Adapter-->>EPE: continue or respond
    end
    EPE-->>Envoy: Result after policy evaluation
    alt Allowed
        Envoy->>Origin: Forward over HTTPS
    else Blocked
        Envoy-->>Client: Return local response
    end
```

## Follow a request

1. The [test harness](testdata/openshell/gateway_test.go) registers `openshell-rest` in the provider registry and loads a [profile](testdata/openshell/profile.yaml) in `demo`. Only workloads labeled `openshell.ai/policy: managed` making HTTPS requests to `api.example.com` match the rule.
2. EPE posts an [Invocation](../reference/httpcallout-api.md) to the provider. The rule uses `request: {}` so the adapter receives request metadata without the original headers or body. It cannot use the client's `X-Team` header to select a policy.
3. The [adapter](testdata/openshell/adapter/src/main.rs) looks up the workload namespace and sandbox UID. In `demo`, `kruise:weekly` selects the [weekly policy](testdata/openshell/adapter/fixtures/candidate.yaml) and `kruise:blocked` selects [deny all](testdata/openshell/adapter/fixtures/deny-all.yaml). Unknown or missing bindings are denied. The adapter checks the host and port before evaluating the method and path.
4. A policy denial returns HTTP 200 to EPE with a `respond` decision and client status 403. A `continue` decision resumes [EPE evaluation](../concepts/epe-policy-evaluation.md). A [later native rule](testdata/openshell/native.yaml) can still block the request with 451.

## Run locally

Run both commands from the Agentio repository root. The [Go test](testdata/openshell/composition_test.go) uses an in-process HTTP server. It varies the sandbox UID while reusing the same request ID and team header, checks header and body disclosure, and verifies selection and native blocking.

```sh
go test -mod=readonly -count=1 -run '^TestScenario_HTTPCalloutSandboxAndNativeBlock$' ./docs/integrations/testdata/openshell
```

For the full test, use Go as specified in [go.mod](../../go.mod), Git, Bash, OpenSSL with `-addext`, Podman and the Rust build prerequisites for [OpenShell at the pinned revision](https://github.com/ai-openshell/openshell/tree/cc422a58be8d32c3909c9ac1679cb73506bd102e). Your local OpenShell clone must contain that commit. Start Podman Machine on macOS. On Linux, Envoy uses host networking with a loopback listener. Use an isolated development environment.

```sh
RUSTUP_TOOLCHAIN=1.95.0 bash docs/integrations/testdata/openshell/verify.sh /path/to/openshell
```

The [script](testdata/openshell/verify.sh) stages a clean Git archive, seeds Cargo with the upstream lockfile and runs the Rust tests. It then starts a loopback adapter and runs the Go tests with Envoy, the EPE gRPC server and a local HTTPS origin. It creates a temporary certificate for both TLS connections. Envoy uses the image pinned in [Dockerfile.gateway](../../docker/Dockerfile.gateway). To reuse a matching local image, set `ENVOY_IMAGE` to its image ID.

## Check the results

Each of the 13 requests checks the client response, the number of calls to the provider endpoint and the number of requests the origin received. The counts below are per request.

| Case | Client status | Callouts | Origin hits |
| --- | --- | --- | --- |
| No profile, label mismatch, or mismatch during provider failure | 200 | 0 | 1 |
| Weekly GET, repeat after a denial, or repeat after recovery | 200 | 1 | 1 |
| Monthly GET, other team's path, POST, or query string | 403 | 1 | 0 |
| Provider returns 503 for a matching request | 500 | 1 | 0 |
| Native block after `continue` | 451 | 1 | 0 |
| EPE unavailable | 500 | 0 | 0 |

The provider failure affects only requests that execute the rule with `failStrategy: Block`. The EPE outage is a separate case. The [Envoy listener](testdata/openshell/envoy.yaml.tmpl) sets `failure_mode_allow: false` for the external processor.

## Scope and trust

This example injects synthetic identities through Envoy filter state and loads profiles in memory. It requires no cluster or credentials. It does not exercise Kubernetes discovery, HBONE identity propagation, OAuth or a deployed gateway. The adapter accepts only the two sandbox-wide fixtures and a narrow set of HTTPS paths. It rejects queries and encoded paths and cannot attest executable identity.

Keep the adapter on loopback. Do not apply the test profiles to a shared cluster. A deployment needs authenticated transport and a trusted way to bind and revoke policies for sandbox identities. Follow the [HTTPCallout server guide](../development/httpcallout-server.md) to configure a provider before selecting workloads. Remove the selection before taking the provider offline.
