# Reusing Service peers in TrafficPolicy rules

## Summary

If an EndpointSlice changes between a Reject rule and an Allow rule, the two rules can see different addresses for the same Service. The compiler now keeps a local map keyed by effective namespace and Service name. Ingress and egress share the first lookup, including empty results. Each new compilation registers its own dependencies and reads the current addresses.

The [regression test](../../pkg/policy/peers_test.go) changes an endpoint between rules and verifies that both rules pick up the change on the next compilation. The guarantee applies to repeated references to the same key. A wildcard and a named Service use separate keys, even when they cover the same endpoints.

## Environment

Both tests compared commit `667ee2e446` with Service peer reuse on an Apple M4 running Go 1.26.8 on macOS arm64. The compilation benchmark used one CPU. The local replay used `GOMAXPROCS=8` with xDS push debounce disabled.

## Workload and method

### Compilation benchmark

Each letter represents a Service with one ClusterIP and the specified number of IPv4 endpoints, grouped into EndpointSlices of up to 100 addresses. Spaces separate rules. For example, `ABCD ABEF ABGH ABIJ` has four rules, each referencing four Services. Only A and B occur in every rule. Four-rule cases use two ingress and two egress rules. Single-rule cases use egress.

The [benchmark](../../pkg/policy/peers_bench_test.go) measures one compilation against static KRT collections. The table reports medians of four samples per build, alternating the order of the builds. To compare with the baseline, copy just the benchmark file to the baseline checkout and run the same benchmark there.

```sh
go test ./pkg/policy -cpu=1 -run '^$' -bench '^BenchmarkServicePeerCompilation$' -benchmem -benchtime=200ms -count=4
```

### Local replay

In each of 1,800 policies, both ingress and egress had a port-specific Reject rule and an Allow rule referencing the same Service. Each update replaced 100 of its 200 endpoints in one EndpointSlice. Twelve simulated ztunnel clients subscribed to 300 directional Authorization resources each over loopback Delta ADS.

Each build ran twice. Each run started with four isolated updates and then issued 60 updates at 10/s. The replay timed each update from KRT injection until all 3,600 resources reached that version or a newer consistent version. ACK timing ended when the server received the corresponding acknowledgements, including late ones. P95 values pool the updates across both runs.

Clients counted an Authorization as mixed if its two rules carried different endpoint versions. They acknowledged mixed resources but excluded them from delivery timing. The replay included compilation, resource generation and gRPC delivery. It excluded Kubernetes API propagation, network transit between nodes and enforcement by a proxy.

## Results

### Cost per compilation

| Endpoints per Service | Rules | Baseline B/op | Reuse B/op | Change in bytes | Baseline µs/op | Reuse µs/op |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | `A` | 1,368 | 1,368 | 0.0% | 1.01 | 1.02 |
| 200 | `A` | 22,568 | 22,568 | 0.0% | 12.37 | 12.58 |
| 200 | `A A A A` | 89,968 | 23,224 | -74.2% | 49.63 | 12.97 |
| 200 | `A B C D` | 89,968 | 89,968 | 0.0% | 50.17 | 50.47 |
| 200 | `ABCD EFGH IJKL MNOP` | 355,648 | 409,960 | +15.3% | 199.07 | 221.83 |
| 200 | `ABCD ABEF ABGH ABIJ` | 355,600 | 274,984 | -22.7% | 198.50 | 143.94 |
| 200 | `ABCD ABCD ABCD ABCD` | 355,600 | 140,752 | -60.4% | 206.40 | 66.92 |
| 200 | `ABCDEFGHIJKLMNOPQRST` | 461,664 | 573,648 | +24.3% | 252.92 | 294.21 |
| 10,000 | `A A A A` | 4,626,036 | 1,157,241 | -75.0% | 2,434.05 | 607.26 |

A rule with a single Service can use the cached address slice directly. Four rules sharing one 200-endpoint Service allocated 74.2% fewer bytes. A rule combining several peers builds its own list of address pointers. When all 20 Services in one rule were distinct, keeping separate lookup results and combining them increased allocations by 24.3%. These figures measure cumulative allocations during compilation. Retained heap size was outside the scope of this benchmark.

### Delivery and consistency

| Update pattern | Updates per build | Baseline delivery P95 | Reuse delivery P95 | Baseline ACK P95 | Reuse ACK P95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| One at a time | 8 | 274 ms | 202 ms | 286 ms | 219 ms |
| 10/s | 120 | 639 ms | 358 ms | 658 ms | 376 ms |

At 10 updates/s, clients observed mixed versions in 27 of 254,065 received Authorization resources on the baseline and 0 of 298,800 with reuse. The server could coalesce updates. Clients received the exact requested version for 58.8% and 69.2% of resource updates respectively. Both builds delivered the final version for all 3,600 resources.

| Metric at 10 updates/s | Baseline | Reuse |
| --- | ---: | ---: |
| Longest wait in the compilation queue | 190 ms | <1 ms |
| Longest wait in the generation queue | 236 ms | 205 ms |
| Peak generation queue depth | 3 | 3 |
| CPU time per burst | 28.7 s | 23.0 s |
| Peak process RSS | 2,272 MiB | 1,321 MiB |

Queue values are maxima across both runs. CPU time and peak RSS are medians of two runs and include the clients and instrumentation. The replay stresses repeated references to a shared Service. Use the compilation benchmark to assess policies with many distinct Services.
