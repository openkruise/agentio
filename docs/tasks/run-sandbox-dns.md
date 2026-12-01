# Run the sandbox DNS service

The standalone `dns-server` accepts a sandbox identity, an exact hostname and an address family over gRPC. It returns IP addresses, an absolute expiration time and an optional structured DNS error. It uses the existing DNS protocol transport, including UDP queries, TCP fallback for truncated replies and ordered upstream failover.

## Start the service

```sh
make build.dns-server
./out/dns-server -listen=127.0.0.1:8053 -upstream=10.96.0.10:53 -cache-capacity=100000 -lookup-timeout=1s
```

`-upstream` accepts a comma-separated list of DNS `IP:port` endpoints. Leave it empty to read nameservers from `/etc/resolv.conf`. Host lookups do not use search suffixes or hosts files. In Kubernetes, use complete names such as `kubernetes.default.svc.cluster.local`.

Build a container from the repository root:

```sh
docker build -f docker/Dockerfile.dns-server -t agentio-dns-server:dev .
```

The container listens on port 8053 and provides the standard gRPC health service. The DNS API is defined in [dns.proto](../../api/dns/v1/dns.proto); generated Go client and server types are committed alongside it. `tools/generate-proto.sh` regenerates them with pinned tools.

## Query with gRPC

From the repository root, using `grpcurl`:

```sh
grpcurl -plaintext -import-path . -proto api/dns/v1/dns.proto \
  -d '{"sandbox":{"uid":"kruise:sandbox-123"},"hostname":"example.com","family":"IPV4_ONLY"}' \
  127.0.0.1:8053 agentio.dns.v1.DNSService/Resolve
```

`sandbox.uid` is required and case-sensitive. The server uses it to select the cache scope. Each server instance should serve a single sandbox discovery scope, where sandbox UIDs are unique. `family` can be `DUAL_STACK` (the default), `IPV4_ONLY`, or `IPV6_ONLY`.

Dual-stack queries run A and AAAA concurrently and return IPv4 addresses first. If one family fails while the other returns addresses, the RPC returns those addresses and an `error` with code `LOOKUP_FAILED`, the failed `family` and a diagnostic `message`. This also covers an NXDOMAIN reply that conflicts with a positive reply for the other family. Partial answers retain the successful answer's expiration and skip the cache so the next request can retry. When there are no usable addresses and a query fails, gRPC returns an error status.

An IPv4 answer with an IPv6 lookup failure looks like this.

```json
{
  "addresses": ["192.0.2.7"],
  "expiresAt": "2026-11-27T02:00:30Z",
  "error": {
    "code": "LOOKUP_FAILED",
    "family": "IPV6_ONLY",
    "message": "resolve example.com type AAAA: i/o timeout"
  }
}
```

Upstreams are tried in order. Each attempt receives an equal share of the remaining lookup deadline across remaining upstreams. Its UDP query and any TCP fallback share that attempt's budget. A shorter enclosing deadline takes precedence.

The service uses plaintext gRPC and trusts the supplied identity. Run it behind a trusted internal caller or an authenticated transport boundary.

## Pool behavior

- Each sandbox UID has its own cache scope by default. Cached answers and in-flight lookups use the same key: the selected scope, normalized hostname and address family.
- All sandboxes currently query the same configured upstreams. The service does not select upstreams or configure custom records per sandbox yet.
- The pool is local to the process and uses a single bounded LRU, with a default capacity of 100,000 entries across all scopes. Size `-cache-capacity` for the distinct combinations reused within their TTL on that replica. For example, 10,000 sandboxes repeatedly querying 20 hostnames in one address family use 200,000 entries. Restarting a replica clears its pool.
- Hits retain the original expiration. Queries start on misses; there is no background refresh. Expired answers are never returned as a fallback after an upstream failure.
- Positive TTLs include the minimum TTL of relevant CNAME and address records. Zero-TTL answers are returned without retention. Query time counts against TTL.
- NXDOMAIN returns `error.code` set to `NAME_NOT_FOUND` and omits `error.family` because it applies to the name. NODATA returns no addresses and omits `error`. Both use upstream SOA TTLs for negative caching. An empty answer without an SOA skips the cache.
- Concurrent callers of the same key share one lookup. Each caller can cancel its own wait; the shared lookup retains its server-configured deadline even if all callers cancel.

Invalid identities, hostnames or address families return `InvalidArgument`; upstream deadlines return `DeadlineExceeded`; upstream failures return `Unavailable`. Only A/AAAA address resolution is exposed, rather than arbitrary DNS record forwarding.

## Verify and benchmark

```sh
make test.dns-server
```

The tests cover isolation, normalization, cache ownership, expiration, negative caching, eviction, cancellation, query coalescing and a real gRPC-to-UDP-DNS path. See the [kind benchmark](../../bench/dns/README.md) for load generation and cluster reproduction.
