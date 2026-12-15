# Gateway throughput and policy processing

## Summary

Two gateways served 5,000 HTTP requests/s with per-generator P99 below 6 ms. At almost 10,000 requests/s the test still recorded zero errors, but P99 reached hundreds of milliseconds.

The cost of adding rules depended on the traffic path. In a separate test, increasing from 1 to 512 HTTP rules barely changed latency over warm tunnels. With 512 distinct SNI rules, opening new tunnels took substantially more CPU in both Envoy and Porter.

## Environment

| Experiment | Deployment |
| --- | --- |
| HTTP load and cold HTTPS | November 2026, ACK, Agentio 0.4.x. Two gateways with 4 vCPU per Envoy, two EPE replicas, four 8 vCPU / 32 GiB agentiod replicas and 200,000 simulated ADS streams. |
| Rules per Sandbox | December 2026, kind, Agentio 0.4.x. One replica each, 2 vCPU each for Envoy, EPE and agentiod, 1 vCPU for Porter. SecurityProfiles delivered over xDS. |
| Extension processing | October 2026, Agentio 0.3.x, single-node kind, Envoy 1.39.4 with two workers. Services used `GOMAXPROCS=2` on a shared host. Static identity and policy fixtures isolated the extension path. |

## Workload and method

The [Sandbox](../../bench/sandbox/README.md) and [stability](../../bench/sandbox/stability/README.md) fixtures describe the simulated inventory and HTTPS paths. The experiments used additional local drivers for timed requests, rule generation, and extension comparisons. Compare rows within an experiment. The revisions, CPU budgets, and request paths differed across experiments.

## Results

### HTTP under steady ADS load

Two generators each targeted one gateway using 1,000 active identities per generator. The P99 range spans the generators and includes waiting in their queues.

| Offered requests/s | Completed requests/s | Requests | Unexpected errors | End-to-end P99 |
| ---: | ---: | ---: | ---: | ---: |
| 2,000 | 2,000 | 80,000 | 0 | 6.59–6.66 ms |
| 5,000 | 5,000 | 300,000 | 0 | 5.66–5.75 ms |
| 10,000 (one generator node) | 9,996 | 600,000 | 0 | 292–308 ms |
| 10,000 (two generator nodes) | 9,986 | 600,000 | 0 | 288–588 ms |

At 5,000 requests/s, each Envoy used about 2 cores. At the highest rate with separate generator nodes, Envoy peaked at 3.65–3.67 cores per replica. Excluding generator queue time still left request execution P99 at 157–577 ms. A throughput target alone would have missed this increase.

### First visits to HTTPS domains

With 5,000 background HTTP requests/s, real ztunnel clients visited new domains through TLS interception. At about 50 new domains/s, all 6,169 requests succeeded. At about 100/s, 17 of 6,216 cold requests disconnected on one gateway within roughly 270 ms. All 6,219 warm requests succeeded. Another seven scheduled requests never entered the generator queue.

A TrafficPolicy publication overlapped the disconnects. Three follow-up runs per condition recorded zero disconnects across 18,733 cold requests without policy changes and 18,604 with changes. The follow-up used the older Address and Authorization subscription mix. The cause remains unresolved.

A separate run timed each request through a real ztunnel while maintaining 5,000 background HTTP requests/s. All requests below succeeded. The client measured TCP connection time to its local interception path and first-byte wait from the end of the HTTP write.

| Path | Requests | DNS P99 | TCP P99 | TLS P99 | First-byte wait P99 | End-to-end P99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First visit, intercepted | 30,006 | 2.28 ms | 0.09 ms | 6.58 ms | 5.78 ms | 14.16 ms |
| Cached certificate, fresh TCP and TLS | 5,499 | 7.39 ms | 0.10 ms | 3.99 ms | 3.82 ms | 13.50 ms |
| First visit, TLS passthrough | 6,000 | 8.68 ms | 0.09 ms | 10.37 ms | 1.68 ms | 21.59 ms |

Each column uses its own distribution. The phase percentiles cannot be added. Earlier cold runs reached a histogram bucket with a 327.68 ms upper bound. The timed run did not reproduce that tail, so the table cannot attribute the earlier spikes to any one phase.

### Rules per Sandbox

Sixteen simulated identities with real Pod certificates shared one SecurityProfile. The driver warmed the certificate cache, verified the intercepted certificate and hostname, and checked the header mutation at the origin. The target rule came last in both workloads.

- At 3,000 requests/s over 64 established HTTPS tunnels, the HTTP rules matched different paths on one host.
- At 450 new tunnels/s, each operation opened CONNECT and performed inner TLS over a reused outer mTLS connection. Distinct hostnames alternated between TLS denial and interception, producing separate SNI rules.

| Rules | Reused tunnel P99 | EPE CPU µs/request | New tunnel P99 | Gateway CPU µs/tunnel | Porter CPU µs/tunnel |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2.260 ms | 207.0 | 3.663 ms | 1,320.0 | 97.0 |
| 8 | 2.224 ms | 210.0 | 3.677 ms | 1,342.5 | 105.4 |
| 32 | 2.238 ms | 210.1 | 3.810 ms | 1,398.6 | 130.7 |
| 128 | 2.293 ms | 216.2 | 4.024 ms | 1,593.1 | 240.2 |
| 512 | 2.308 ms | 227.9 | 6.648 ms | 2,252.5 | 672.9 |

Values are medians across three 12-second runs per setting. Latency starts at the scheduled arrival time. CPU comes from container cgroup deltas, including the gateway agent in the Envoy container. All 621,000 measured operations succeeded. The two workloads differ in both rule layout and connection reuse.

With the same interception action for all 512 domains, the compiler grouped them into one SNI rule and new-tunnel P99 was 3.994 ms at 450/s. With 512 separate rules and 1,000 new tunnels/s offered, the test achieved 972–997/s. Gateway CPU reached 1.98–2.00 cores and end-to-end P99 ranged from 131 to 413 ms over three runs.

### Adding an external processor or an HTTP callout

A separate fixture compared a second Envoy external processor after EPE with a callout from inside EPE. The load generator used concurrency 64 and verified the response body and header mutation. Headers-only runs still forwarded the full body. In body-processing runs EPE evaluated MCP rules and the extension received the entire body.

| Processing | Body | EPE only | Second ext_proc | HTTPCallout HTTP/1.1 | HTTPCallout h2c |
| --- | ---: | ---: | ---: | ---: | ---: |
| Headers | 1 KiB | 17,468 | 13,780 | 15,132 | 14,212 |
| Headers | 64 KiB | 11,702 | 9,508 | 11,068 | 10,866 |
| Headers | 1 MiB | 2,153 | 1,986 | 2,145 | 2,094 |
| Body | 1 KiB | 16,042 | 11,888 | 12,886 | 12,204 |
| Body | 64 KiB | 4,841 | 4,677 | 3,167 | 3,285 |
| Body | 1 MiB | 391 | 389 | 293 | 303 |

Values are median successful requests/s over three runs. The 1 MiB h2c body case had 199 failures in 7,500 requests. All other cells completed without errors. The two extension paths also see different headers because the second processor runs after EPE applies its mutations. For a separate study of transport settings, see [EPE HTTPCallout benchmarks](../design/epe-benchmarks.md).
