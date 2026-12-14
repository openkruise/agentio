# Traffic during rollouts, upgrades, and sustained load

## Summary

With 200,000 simulated ADS streams, restarting the same Agentio build across the control plane, gateway, and EPE produced zero unexpected HTTP errors in 191,500 requests. During a separate cross-version upgrade, the gateways temporarily had no ready replicas and 19.57% of requests failed. Test the actual version transition before relying on the results of a rolling restart.

## Environment

These November 2026 experiments ran on isolated ACK clusters. The two upgrade tests targeted different revisions of Agentio 0.4.x.

| Test | agentiod replicas and limits | Gateway / EPE replicas |
| --- | --- | --- |
| Earlier upgrade, 200,000 streams | 4 × 8 vCPU, 32 GiB each | 2 / 2 |
| Restarts and traffic component upgrade | 4 × 8 vCPU, 32 GiB each | 2 / 2 |
| 12-hour run | 2 × 6 vCPU, 24 GiB each | 2 / 2 |

The older control plane had a 52 GiB limit per replica. The later experiments set `failureModeAllow=false` for EPE communication failures. The 50,000-stream upgrade changed only the traffic components and this setting. The differences in revision, scale, and upgrade scope limit direct comparisons.

## Workload and method

Simulated clients maintained authenticated ADS streams. Four real Sandbox clients kept their existing ztunnel processes during the rollout tests and generated about 1,000 HTTP requests/s in total. Separate probes exercised allowed and blocked paths and HTTPS passthrough. See the [Sandbox stability fixtures](../../bench/sandbox/stability/README.md) for related traffic patterns.

HTTP counts use requests completed in each change window. The tests continued to observe ADS readiness and policy probes after the rollout. Recovery times start at the change, including the time spent rolling components. A first sample at full readiness can precede sustained recovery.

## Results

### Restarts and a traffic component upgrade

The following runs used the later revision. Each row covers one change.

| Change | ADS target | HTTP window | Unexpected HTTP errors / requests | Lowest sampled ADS ready | Full readiness confirmed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Restart EPE | 200,000 | 25.12 s | 0 / 25,000 | 200,000 | No observed drop |
| Restart agentiod, gateways, and EPE | 200,000 | 191.65 s | 0 / 191,500 | 132,753 | 239.48 s |
| Upgrade traffic components | 50,000 | 93.98 s | 36 / 94,000 | 28,507 | 116.93 s |

The EPE-only window ended at a load-rate change. The other HTTP windows ended at rollout completion. Both policy paths passed in all 13, 137, and 67 probe rounds respectively. The separate HTTPS checks also passed.

All 36 upgrade errors were HTTP 500 responses. Logs linked at least 13 to the old gateway, which recorded EPE connection refusals as the last old EPE terminated. The remaining errors could not be attributed individually. The next 30,000 HTTP requests completed without errors.

### Earlier upgrade with 200,000 streams

The earlier direct Helm upgrade ran with two 4 vCPU / 4 GiB Envoy containers. The clients and ADS shards stayed running throughout the change.

| HTTP window | Requests | Unexpected errors |
| --- | ---: | ---: |
| Before | 30,000 | 0 |
| During the 215-second rollout | 213,750 | 41,831 |
| After recovery | 30,000 | 0 |

The error rate stayed at or above 95% for 39 consecutive seconds. Both old gateway Pods were OOM-killed. The old control plane rejected the new gateway node type during startup, and samples showed an interval with zero ready gateways. Two old control-plane replicas also ran out of memory.

ADS readiness fell to 112,015 and first returned to 200,000 at 152 seconds. Sustained readiness was confirmed at 241 seconds. HTTP recovery was confirmed at 196 seconds after three consecutive batches on every generator with zero errors, P99 below 10 ms, and at least 95% of the target rate.

Of 130 expected denials, 101 returned the intended response and 29 disconnected. Of 130 expected allows, 96 succeeded and 34 disconnected or timed out. The disconnected probes provided no policy verdict.

### Why latency can remain high after an upgrade

A separate upgrade at 5,000 HTTP requests/s with the earlier revision recorded 10,189 unexpected errors in 1,269,178 HTTP requests during the change window. Once both gateways were ready, an existing connection pool sent all 25,000 sampled requests to just one gateway. The two gateways used about 3.62 and nearly zero CPU cores. The last 150,000 requests had zero errors but per-generator batch P99 remained at 232–256 ms.

Reopening only the HTTP connections through the same Service spread traffic across both gateways. Each used about two cores. The next 300,000 requests completed at 4,999.89 requests/s with zero errors and P99 of 3.89–7.83 ms. The 200,000 ADS streams recorded no new reconnects during this retest.

### Twelve hours of mixed traffic

The later revision ran with about 50,000 simulated ADS streams, 1,000 HTTP requests/s and 100 HTTPS requests/s. Real ztunnel clients exercised first visits to intercepted domains, warm requests, uploads, downloads, streaming responses, and policy denials.

| Observation | Result |
| --- | --- |
| HTTP | 42,545,000 requests, zero unexpected errors |
| HTTPS | 4,319,987 requests, zero unexpected errors or observed unintended allows |
| ADS | 241 samples, minimum 49,998 ready, final 49,999 ready, 112,759 reconnect events |
| Maintenance | Three scheduled rollouts completed and two policy updates took 1.144 s and 1.142 s |
| Certificates and memory | Repeated certificate changes on a warm domain, agentiod working set peaked at 5.98 GiB per replica and ended at 4.14–5.32 GiB |

The highest single-generator HTTP batch P99 reached 843.51 ms. The retained run summary supports the counts above. The full time series and individual request traces were unavailable for this review, so the cause of the spike remains unresolved.
