# Performance reports

Use these reports to compare your workload with a measured deployment. Check the deployment, workload, and measurement method before comparing results.

| Report | Question | Test scope |
| --- | --- | --- |
| [Sandbox scale and policy delivery](control-plane-scale.md) | How quickly do policy updates reach clients during creation, global changes, and connection expiry? | 150,000–200,000 ADS streams on ACK and a separate 300,000-stream optimization experiment |
| [Reusing Service peers in TrafficPolicy rules](service-peer-reuse.md) | Can two rules see different endpoints for the same Service, and how much does reuse save? | 1,800 policies, 200 endpoints, 12 Delta ADS streams and a compilation microbenchmark |
| [Switching SecurityProfiles with Pod labels](securityprofile-label-switching-100k.md) | How soon do both EPE replicas enforce the new policy after a label change? | 100,000 simulated Sandboxes, 100,000 ADS streams, 5,000 background requests/s |
| [Gateway throughput and policy processing](gateway-performance.md) | How do connection reuse, rule count, and external processing affect latency and CPU? | HTTP load, cold HTTPS, 1–512 rules per Sandbox, and extension comparisons |
| [Rollouts and sustained load](rollouts-and-stability.md) | When do requests and ADS streams recover during restarts and upgrades? | 50,000–200,000 ADS streams and a 12-hour mixed workload |
| [EPE HTTPCallout benchmarks](../design/epe-benchmarks.md) | How do HTTP/1.1 and HTTP/2 connection pools behave under load? | Local Envoy, EPE, and callout server with controlled response delays |

## Adding a report

Save your report in this directory and link it in the table above. Use the [template](template.md) as a starting point. Adapt the sections, metrics, and presentation to the test.

Keep raw logs and sensitive data out of the repository.
