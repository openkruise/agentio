# Sandbox scale and policy delivery

## Summary

With 200,000 existing ADS streams, four HTTPS probes observed a change to a shared policy body after 1.50 seconds. Adding the policy took 28.01 seconds and removing it took 33.62 seconds. Adding or removing a policy also changes which workloads reference it.

A separate run measured how long newly created Sandboxes waited for their policies. In a batch of 20,000, the P99 from starting a creation request to observing both the policy and its binding was 5.56 seconds. This includes Pod provisioning.

## Environment

The November 2026 tests used different revisions of Agentio 0.4.x on isolated Alibaba Cloud Container Service for Kubernetes (ACK) clusters. Four agentiod replicas served both the simulated sidecars and policy consumers. Each replica had 8 vCPU and 32 GiB. The gateway and Egress Policy Enforcer (EPE) each had two replicas.

| Experiment | Existing authenticated ADS streams |
| --- | ---: |
| Global profile | 200,000 |
| Creation, claim, and inline rules | 200,000 |
| Connection expiry | 150,000 |

The last section describes a separate single-replica experiment on kind. The deployments differ too much to infer a scaling curve from their results.

## Workload and method

The tests used the [Sandbox benchmark](../../bench/sandbox/README.md) with local workload drivers. KWOK supplied simulated Pod status. Each existing Sandbox had its own Pod and authenticated Delta ADS stream. Small groups of real clients sent application requests through the gateways. The stream count describes the control-plane load.

Each experiment used a different observation point. HTTPS probes checked enforcement, xDS subscribers checked resource delivery, and simulated clients reported connection readiness.

## Results

### Changing one GlobalSecurityProfile

One profile selected the full inventory. The timer started before issuing each API operation. Four real Sandbox clients requested the affected path over HTTPS in parallel. Each round was followed by a one-second pause. Confirmation required three consecutive rounds where all four returned the expected status. The two time columns refer to the first and third rounds of that successful sequence.

| Change | Expected status | First matching round | Confirmation |
| --- | ---: | ---: | ---: |
| Add profile | 451 | 28.01 s | 31.72 s |
| Edit the block response | 452 | 1.50 s | 5.06 s |
| Delete profile | 200 | 33.62 s | 37.06 s |

Each operation ran once. The four probes cannot establish when every Sandbox switched. During the earlier gateway load test, agentiod used about 13.3 GiB of working memory per replica and peaked at 0.79 CPU cores. During the global changes the highest per-replica samples reached 22.34 GiB and 6.82 cores. Allow headroom for configuration changes when sizing for steady connections.

For small changes to existing workloads, see [switching SecurityProfiles with Pod labels](securityprofile-label-switching-100k.md).

### Creating Sandboxes with inline rules

Each new Sandbox carried a unique HTTP deny rule. The driver created the Sandbox and Pod, then associated them. An EPE-style xDS client subscribed by name before creation. The batches accumulated, while the existing 200,000 ADS streams stayed connected. The new objects did not open additional sidecar streams.

| New pairs | Completed pairs/s | Sandbox create API P99 | Policy received P99 | Policy and binding received P99 | Whole batch |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 387 | 35.8 ms | 366 ms | 488 ms | 2.76 s |
| 5,000 | 560 | 57.9 ms | 451 ms | 547 ms | 9.27 s |
| 20,000 | 751 | 123.5 ms | 2.34 s | 5.56 s | 30.26 s |

Per-object timings start when the client sends the Sandbox creation request. The last column spans the entire batch through the last observed binding. All 26,000 pairs reached the subscriber without write errors. In the largest batch, writes finished after 26.63 seconds. Binding required an available Pod IP, so the delay also depended on KWOK. Existing clients completed 3,192 requests during that write window without errors.

### Checking the first request

Separate tests checked real Sandbox traffic with the same 200,000-stream background. Each rule had a distinct deny response. An allowed control path verified upstream reachability.

| How the rule was supplied | When the first request started | First requests denied as intended | All requests to the blocked path denied as intended |
| --- | --- | ---: | ---: |
| On Sandbox creation | First observation of Pod readiness | 8/8 | 40/40 |
| On a warm-pool SandboxClaim | Claim completed and associated Pod found | 8/8 | 40/40 |
| Added to an already running Sandbox | Immediately after the annotation write succeeded | 67/96 | 1,053/1,152 |

All eight claims reused the original Sandbox and Pod UIDs. The last row covered three rounds on 32 Sandboxes. All 96 updates eventually took effect, but 29 first requests still reached the upstream. The rows have different starting events. The small creation and claim samples cannot guarantee immediate enforcement for every delivery.

### Expiring 150,000 ADS connections

To observe two expiry cycles, the test reduced `AGENTIO_KEEPALIVE_MAX_SERVER_CONNECTION_AGE` from six hours to five minutes. Each agentiod replica used local authentication and admitted up to 3,000 new streams/s. Initial startup took 57.48 seconds to reach two consecutive fully ready samples. Clients then reconnected as gRPC staggered connection expiry. Real clients sent about 1,000 HTTP requests/s.

| Observation | First cycle | Second cycle |
| --- | ---: | ---: |
| Reconnects | 150,000 | 150,000 |
| Estimated peak reconnects/s, sampled about every 6 s | 2,597 | 2,022 |
| Lowest sampled ready count | 149,928 | 149,933 |
| HTTP requests in complete generator batches | 102,500 | 161,012 |
| Unexpected HTTP errors | 0 | 0 |
| Highest batch P99 | 21.75 ms | 26.21 ms |
| Peak agentiod working set per replica | 13.46 GiB | 13.26 GiB |

Both cycles ended with all streams ready. The highest pre-expiry working set was 11.05 GiB per replica. One SDS response failed to send between cycles, with no corresponding probe failure. The test covered staggered expiry. A simultaneous outage could cause a larger reconnect burst.

### Historical experiment with 300,000 dedicated streams

An October 2026 experiment compared Agentio 0.3.x with and without the [Sandbox notification optimization in PR #159](https://github.com/openkruise/agentio/pull/159). Both runs disabled the compatibility projection of Sandbox SNI rules into Workload. One agentiod replica ran on kind with 32 vCPU, a 160 GiB memory limit, and `GOMEMLIMIT=128GiB`. Each simulated Pod had its own authenticated stream and eight domain rules. There were no shared profiles.

Each batch changed 1,000 Sandboxes. Completion ran from the first write until all 1,000 target clients observed the new version, with roughly one-second polling. The table shows mean batch times and the peak cgroup memory across the six batches per build.

| Measurement | Baseline | Scoped notifications and queue reuse |
| --- | ---: | ---: |
| Writes limited to 100/s, two batches | 28.05 s | 10.02 s |
| Burst of 1,000 writes, four batches | 12.74 s | 1.55 s |
| Peak agentiod cgroup memory | 115.52 GiB | 40.71 GiB |

All 300,000 streams remained ready after each batch. Direct EPE checks passed for 100 identities per batch. The disabled projection and direct EPE checks limit this comparison to the optimization under test. The memory peaks do not establish a minimum deployment size.
