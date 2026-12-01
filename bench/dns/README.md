# Sandbox DNS benchmark

See the [November 26 baseline on single-node kind](results-20261126.md).

Run real gRPC clients in a separate Pod against the standalone DNS server through its Kubernetes Service. A deterministic DNS upstream returns `192.0.2.7` / `2001:db8::7`, supports UDP/TCP and counts actual DNS requests at `/stats`. This separates gRPC/cache cost from public DNS latency.

## Go benchmarks

```sh
go test -p=1 -run '^$' -bench 'Benchmark(PoolResolve|TransportLookup|GRPCResolveHit)$' \
  -benchmem -cpu=2 -count=6 ./pkg/dns ./cmd/dns-server
```

`PoolResolve` measures hits across 1,024 warmed scopes and misses that insert and evict an entry on every call. It uses an in-memory upstream and checks the lookup count. `TransportLookup` sends IPv4 and dual-stack queries to a loopback UDP server. `GRPCResolveHit` measures the full unary RPC over a shared TCP connection after warmup. The loopback benchmarks include both ends in their allocation counts.

## Run on kind

Prerequisites: Docker, kind, kubectl and Python 3. From the repository root:

```sh
docker build -f docker/Dockerfile.dns-server -t agentio-dns-server:dev .
docker build -f bench/dns/Dockerfile -t agentio-dns-bench:dev .
kind load docker-image --name YOUR_CLUSTER agentio-dns-server:dev agentio-dns-bench:dev
kind get kubeconfig --name YOUR_CLUSTER > /tmp/sandbox-dns.kubeconfig
KUBECONFIG=/tmp/sandbox-dns.kubeconfig bash bench/dns/run-kind.sh out/dns-bench
```

The script creates or updates only `sandbox-dns-bench`. Use a dedicated benchmark namespace with no unrelated workloads. It leaves the benchmark resources and results for inspection. Remove them when finished:

```sh
KUBECONFIG=/tmp/sandbox-dns.kubeconfig kubectl delete namespace sandbox-dns-bench
```

Server limits are 2 CPUs / 512 MiB; load-generator limits are 4 CPUs / 2 GiB; upstream limits are 2 CPUs / 256 MiB. The script first verifies the real cluster DNS path, then changes the server upstream to the fixture Service IP. Later rollouts clear cache state between scenarios.

| Scenario | Keys | Measured requests | Load |
| --- | ---: | ---: | --- |
| cluster-dns | 1 | 10 | Resolve the Kubernetes Service using Pod resolv.conf |
| hot-single | 1 | 1,000,000 | 64 workers after warmup |
| hot-100k | 100,000 | 1,000,000 | 10,000 sandboxes × 10 domains, 64 workers after warmup |
| cold-100k | 100,000 | 100,000 | 128 workers, no warmup, one lookup per key |
| offered-20k | 100,000 | 400,000 | 20,000 scheduled requests/s, 128 workers |
| uncached | 10,000 | 200,000 | Upstream TTL zero, 64 workers, no warmup |

Every measured response must contain the expected address and an expiration field. Clients connect using gRPC health checks before warmup. Failures make the client exit unsuccessfully. Latencies use the shared [`bench/load`](../load/README.md) scheduler. Offered-rate latency includes queueing, whereas zero rate uses closed-loop concurrency. Each scenario uses four shared gRPC connections by default.

Each scenario writes a result JSON, upstream query counters before/after the run, and kubelet summary snapshots before/after the run. Counter deltas include warmup queries. Hot-100k should issue exactly 100,000 upstream requests during warmup and none during measurement. CPU snapshots include warmup, scheduling and polling overhead; the kubelet samples asynchronously, so they are approximate and are not per-RPC CPU profiles. These are single-node kind measurements, not cross-node network or external DNS benchmarks.

For a custom run:

```sh
go run ./bench/dns/load -target=127.0.0.1:8053 \
  -sandboxes=1000 -domains=10 -requests=200000 -concurrency=64
```

Override `-hostname`, `-expect-ip`, `-family`, `-rate`, `-connections`, `-warmup` and `-timeout` as needed. Generated hostnames require the deterministic fixture. The upstream fixture is a benchmark tool that answers every queried name, rather than a recursive resolver.
