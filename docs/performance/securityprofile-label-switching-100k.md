# Switching SecurityProfiles with Pod labels at 100,000 Sandboxes

## Summary

How long does a request keep using the old `SecurityProfile` after a Pod label changes?

With two existing profiles, 100,000 active ADS streams, and 5,000 background requests/s, **both Egress Policy Enforcer (EPE) replicas logged the new policy within 531 ms in all 300 single-Pod switches**. The protocol medians ranged from 111 to 113 ms. The first request immediately after each of those 300 successful PATCHes still used the old policy.

A one-second wait cannot guarantee revocation. Even with only two profiles, 24 of 500 switches on previously unprobed Pods took more than one second to meet the client observation criterion. Under continuous label changes and Sandbox turnover, the client observed a P99 of 9.52 seconds.

## Environment

- Agentio version: 0.4.x
- Kubernetes version: 1.35
- Cluster: isolated Alibaba Cloud Container Service for Kubernetes (ACK) cluster
- Test date: 2026-12-14

| Component | Replicas | Limits per replica |
| --- | ---: | --- |
| agentiod | 4 | 8 vCPU, 16 GiB, `GOMEMLIMIT=12GiB` |
| Egress gateway (Envoy) | 2 | 4 vCPU, 4 GiB |
| Porter | 2 | 1 GiB, no CPU limit |
| EPE | 2 | 4 vCPU, 8 GiB |

All clients shared one control-plane deployment. EPE fetched SecurityProfiles over xDS. The two EPE replicas connected to different agentiod replicas for the main single-Pod test. Agentiod used local workload authentication, a limit of 3,000 new xDS streams/s per replica, push concurrency of 256, a 30-second initial admission timeout, and Kubernetes client QPS/burst of 1,000/2,000. The deployment set `AGENTIO_KRT_DEBOUNCE` to 100 ms and `AGENTIO_KRT_DEBOUNCE_MAX` to 5 seconds.

The tests used 100,000 simulated sidecars and a small active traffic population. They did not exercise 100,000 application processes, simultaneous TLS handshakes, or a change from TLS passthrough to interception on an existing connection. Persistent tunnels also reduced the work Porter had to do. These runs do not establish maximum capacity or a propagation deadline for other deployments.

## Workload and method

The run extended the [Sandbox benchmark](../../bench/sandbox/README.md) with a label-switching probe, persistent inner HTTP connections, and per-replica audit correlation. Those extensions were local to this run. The following steps describe how to reproduce the workload with equivalent probes.

1. Create 100,000 Kubernetes Sandbox objects and their 100,000 Pods in one namespace. Use KWOK to simulate Pod status on 500 virtual nodes. Assign half of the Pods `policy-group=a` and half `policy-group=b`.
2. Use `watch-sidecar` to open one authenticated Aggregated Discovery Service (ADS) stream per Pod. Subscribe to Address, Sandbox, and TrafficPolicy. Wait for all 100,000 streams to be ready. The test used simulated ztunnel clients and real agentiod, gateway, Porter, and EPE processes.
3. Install two namespaced SecurityProfiles with equal priority. Each selects one label value and blocks exact paths as shown below. The upstream returns HTTP 200 for allowed requests.
4. Send 5,000 requests/s from 100 background identities through mTLS CONNECT tunnels. Split traffic evenly between HTTP and HTTPS. Send 80% to `/ok` and 20% to `/deny`. Use separate identities for switch probes.
5. Read `/marker` on a warm connection, PATCH the Pod label to the opposite group, then immediately request `/marker` again. Wait 10 ms between each response and the next request. After the required consecutive matches, request `/a`, `/b`, `/deny`, and `/ok` in sequence and compare all four responses with the target row.

| Pod label | `/marker` | `/a` | `/b` | `/deny` | `/ok` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `policy-group=a` | 451 | 451 | 200 | 453 | 200 |
| `policy-group=b` | 452 | 200 | 452 | 453 | 200 |

### Timing and interpretation

Both measurements start when the client receives a successful Kubernetes PATCH response. They exclude certificate issuance and API write time.

- **Both replicas.** For each switch, find the first audit entry for the target profile on each EPE for that Pod and path. Use the later of the two timestamps. This estimate includes request sampling, log timing, and any clock skew between nodes.
- **Client observation.** Use the client clock and record the first response in a run of 12 consecutive target markers, or three where indicated. This measures what a client sampled. It can miss a replica that still uses the old profile. A follow-up mismatch means at least one of the four subsequent requests returned an unexpected code.

Each latency row describes one run. Switch percentiles use the nearest rank among completed observations. The normal probe deadline was 30 seconds. The tables separate observations made during a backlog from the runs after it cleared.

## Results

### One warm Pod with two profiles

Each protocol reused an established connection for 100 alternating switches. The HTTPS tests verified the inner TLS certificate and used TLS interception throughout.

| Inner protocol | Switches with both replicas observed | P50 | P95 | P99 | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 | 100/100 | 111.1 ms | 235.1 ms | 436.1 ms | 490.3 ms |
| HTTP/1.1 over TLS | 100/100 | 112.3 ms | 409.1 ms | 490.1 ms | 522.5 ms |
| HTTP/2 over TLS | 100/100 | 112.5 ms | 360.5 ms | 493.8 ms | 530.4 ms |

In 121 of 300 switches the client saw an old marker after first seeing the new one. The audit logs showed the replicas switching at different times. Within each switch, no individual replica logged a return to the old profile. All 300 follow-up checks passed after 12 consecutive target markers.

An earlier HTTP/1.1 run used 8 GiB per agentiod replica and `GOMEMLIMIT=6GiB`. Both replicas were observable for 99 of 100 switches, with a median of 390 ms and a maximum of 902 ms. The test rebuilt the ADS connections when changing the memory settings, so the data cannot isolate the effect of memory alone.

### Bursts and repeated changes with two profiles

These rows use client observation. The driver picked the target label from the last observed marker. A stale marker could cause a repeated write of the same value. Warm batches synchronized the PATCH requests after warming the connections. The 1,000-Pod batch limited concurrent probes to 200, so its delays include waiting for a probe slot. The cold run skipped the initial request and targeted 100 changes/s with 64 workers.

| Scenario | PATCH attempts | Consecutive matches | P50 | P99 | Max | Follow-up mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 warm Pods | 10 | 12 | 181 ms | 195 ms | 195 ms | 0 |
| 100 warm Pods | 100 | 12 | 141 ms | 156 ms | 157 ms | 0 |
| 1,000 warm Pods | 1,000 | 3 | 587 ms | 714 ms | 719 ms | 127 |
| 500 cold Pods | 500 | 3 | 427 ms | 1,184 ms | 1,328 ms | 85 |
| Repeated writes to one Pod | 1,000 | 3 | 121 ms | 343 ms | 686 ms | 186 |

No probe timed out in these five runs. After writes stopped, all 1,610 distinct Pods in the first four rows passed the marker and follow-up checks. Of the 1,000 attempts on one Pod, 107 repeated the previous target. Excluding these writes, the remaining 893 attempts had a P50 of 133 ms, a P99 of 346 ms, and 162 follow-up mismatches. Across all 1,000 attempts, both mutually exclusive paths returned 200 in 67 checks and both were blocked in 74 checks. These were separate requests that could reach different replicas. The shared `/deny` path always returned 453.

Changing an unrelated label on 1,000 Pods left all observed policy decisions unchanged. In separate write batches of 5,000 and 10,000 Pods at approximately 1,000 writes/s, all 15,000 final markers matched the requested labels.

### Continuous label writes with two profiles

A separate writer ran for 16 seconds at each rate. Another client targeted 10 switch probes/s on other Pods, with 150 switches per run and 12 consecutive matches. There were no probe timeouts.

| Background PATCHes/s achieved | Client P50 | Client P99 | Max | Follow-up mismatches |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 3.79 s | 7.56 s | 7.56 s | 0 |
| 100 | 5.56 s | 9.71 s | 9.80 s | 2 |
| 500 | 3.40 s | 8.56 s | 8.62 s | 7 |
| 1,000 | 2.00 s | 4.22 s | 4.23 s | 1 |

The runs started with different subscription populations and outstanding work. The lower P99 at 1,000 writes/s does not establish a higher sustainable rate.

### Profile count and namespace layout

The probe switched one Pod between A and B over HTTP/1.1 and required 12 consecutive matches. The table includes only runs after the corresponding bulk changes had settled. All listed switches completed within the deadline.

| Namespaces | Profiles per namespace | Switches | Client P50 | Client P95 | Max |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2 | 100 | 89 ms | 223 ms | 445 ms |
| 1 | 10 | 50 | 99 ms | 219 ms | 449 ms |
| 1 | 100 | 50 | 110 ms | 199 ms | 539 ms |
| 1 | 1,000 | 50 | 110 ms | 415 ms | 524 ms |
| 1 | 10,000 | 100 | 110 ms | 306 ms | 676 ms |
| 100 | 10 | 100 | 100 ms | 507 ms | 614 ms |

The 10,000-profile run distributed the inventory evenly across the profiles. The 100-namespace run used 1,000 Pods per namespace. In that layout, changing 1,000 Pods in one namespace at 79 writes/s yielded a client P99 of 5.33 seconds with three consecutive matches. Of the 1,000 follow-up checks, 643 initially disagreed with the target. All 1,000 passed on readback.

With 1,000 profiles in one namespace, the test also varied how many profiles selected the same Pod. Extra profiles selected a second, stable label. For 2, 5, 10, 20, and 50 matching profiles, the client medians were 111, 111, 112, 112, and 115 ms respectively, with 50 switches per setting. This measured changing one binding while the other matches stayed in place.

### Bulk changes and backlog

The largest delays occurred during bulk changes in a single namespace. The steady-state table above would hide these delays.

| Change | Observation during the backlog |
| --- | --- |
| Add 900 profiles to reach 1,000 | Two consecutive probes hit the 30-second deadline. The next attempt met the client criterion about 71 seconds after the first PATCH. |
| Add 9,000 profiles to reach 10,000 | The API accepted the profiles in 5.1 seconds. Both agentiod replicas serving EPE published the probe Pod's Workload immediately, then published it again 12 min 42 s and 13 min 57 s after the PATCH. Requests still saw the old marker during the gap. One of 50 subsequent probes still timed out. |
| Redistribute 100,000 Pods across 10,000 profiles | Writes finished in 118 seconds at about 850 PATCHes/s. A slow agentiod replica published a Pod near the end of the batch 33 min 14 s after its PATCH. During the backlog, 62 of 100 probes hit the 30-second deadline. Of those 62, 50 repeated the preceding target label. |

Publication times above describe individual Workload updates. To check enforcement independently, the test requested a path unique to each new profile on 9,998 Pods near the end of the batch. All 9,998 initially returned 200. After the backlog cleared, all 9,998 returned the expected 455. A marker shared by several profiles could have missed these stale bindings.

### One hour of mixed traffic

The 100-namespace layout also included three GlobalSecurityProfiles, 100 TrafficPolicies, and 30 Sandboxes with inline rules. The probes targeted five Pods in parallel in batches of 10 writes per Pod. The test kept 100,000 ADS streams connected while writing 100 Pod labels/s, updating a profile body every 10 seconds, and creating and deleting a temporary profile once a minute. A separate pool created 20 Sandbox/Pod pairs per second and retained the newest 200 pairs without opening additional ADS streams.

Before the mixed run, the first check about 15 seconds after adding the global profiles still received HTTP 200 on 12 of 30 Pods for a path that should return 455. A second check 26 seconds later received 455 on all 30.

- **Label writes.** Of 1,615 probes started during the hour, 1,565 took more than one second. One probe repeated the previous target for its Pod. With 12 consecutive matches, the client P50 was 5.84 s, P95 was 6.69 s, P99 was 9.52 s, and the maximum was 10.62 s. No probe timed out. In one follow-up check both mutually exclusive paths returned 200. The common deny path remained blocked.
- **Both replicas.** A separate set of 24 switches on two other Pods had matching audit entries from both replicas. The median time to observe both was 4.16 s and the maximum was 5.29 s.
- **Background requests.** Two generators completed 17,949,999 requests in 718 complete 10-second windows, about 5,000 requests/s combined, with zero unexpected responses or transport errors. The median window P99 was 1.68 ms and the worst was 2.53 ms. These measurements exclude generator scheduling delay. The background identities did not switch policies.
- **Recovery.** All 100,000 ADS clients remained ready with zero recorded reconnects. No agentiod, gateway, Porter, or EPE container restarted. Readback began about 45 seconds after writes stopped. The test compared 9,800 evenly spaced Pods across 98 namespaces and five reads each on another 30 Pods against the final Kubernetes labels. All 9,950 checks passed. The 30 Pods also returned the expected responses for both inline and global rules.

The 5,000 requests/s background stream checked unaffected traffic. Its zero error count coexisted with stale decisions on changing Pods. For permission revocation, a successful PATCH or a single matching request does not establish that every replica has switched.

Node statistics sampled about every 20 seconds gave the following per-container results, pooling samples across replicas and time.

| Component | Median CPU (cores) | Peak CPU (cores) | Median working set (MiB) | Peak working set (MiB) |
| --- | ---: | ---: | ---: | ---: |
| agentiod | 6.46 | 7.06 | 11,593 | 11,651 |
| Envoy | 1.14 | 1.39 | 100 | 100 |
| EPE | 0.62 | 0.76 | 91 | 113 |
| Porter | <0.001 | 0.002 | 34 | 37 |
