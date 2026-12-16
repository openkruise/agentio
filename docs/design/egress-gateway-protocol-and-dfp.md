# Egress gateway protocol detection and destination restrictions

> Design note. This page records protocol-detection and destination-filter behavior behind [Route traffic through an egress gateway](../tasks/route-traffic-through-egress-gateway.md).

## Protocol detection and server-first connections

The gateway waits up to one second for protocol detection, both inside the CONNECT tunnel and after TLS termination. If inspection times out, the gateway closes the connection instead of selecting a TCP forwarding chain. Server-first clients, such as SMTP and MySQL clients that wait for a server greeting without sending data, therefore time out and are disconnected on this path.

A client that delays its first HTTP request or TLS ClientHello beyond this window is also disconnected, preventing delayed traffic from bypassing HTTP inspection or policies that depend on detecting TLS/SNI through the timeout fallback. Traffic that completes protocol detection retains its normal routing and policy behavior. This applies to both native and legacy gateways.

After TLS termination, the gateway detects HTTP only. Non-HTTP payloads, including another TLS stream, are forwarded unchanged over a new TLS connection. Fixed ServiceEntry endpoints retain their original IP and port; other destinations resolve the outer SNI and retain the original port. Upstream SNI and certificate name validation use the outer TLS SNI; an inner ClientHello never selects a new destination. HTTP requests retain their existing routing and policy processing.

The TCP path does not run HTTP request-level EPE authorization. Configured ServiceEntry endpoint IPs require a matching TLS SNI before passthrough or termination; plain opaque TCP cannot satisfy that binding. Native TLS passthrough resolves and authorizes the SNI destination before ORIGINAL_DST forwarding, retaining the original port. A matching endpoint binding uses ORIGINAL_DST with its configured IP and port. Allowing TLS termination is not equivalent to authorizing an HTTP request. TCP forwarding after termination does not advertise HTTP ALPN upstream; protocols that require a custom ALPN are not supported by this termination path.

## Destination restrictions

The native `agentio-egress` gateway checks actual upstream destinations using `AgentioConfig.egressAuthorization.deniedCIDRs` plus mandatory restrictions:

| Destination | Denied ranges |
| --- | --- |
| Loopback | `127.0.0.0/8`, `::1/128` |
| Unspecified | `0.0.0.0/32`, `::/128` |
| Link-local | `169.254.0.0/16`, `fe80::/10` |
| Global `sandboxExtProc.serviceRef` | Each Service ClusterIP and backend IP as `/32` or `/128` |

Equivalent IPv4-mapped IPv6 addresses are also filtered. Other private service addresses and Alibaba Cloud metadata at `100.100.100.200` remain allowed by this default.

The compiler combines cluster-derived IPs from all registered sources into a sorted, deduplicated set for native gateways. Each source uses KRT to subscribe to its inputs. An IP stays denied until the last source drops it, subject to the static restrictions. The sandbox processor source tracks the global Service and its endpoints across all ports and readiness states. Only the internal EDS assignment filters endpoints by port and readiness.

TCP CONNECT admission leaves destination authorization to the forwarding path, after target selection. One Rust library supplies TCP and HTTP entry points sharing CIDR evaluation and a process-wide DNS resolver. The TCP entry point also evaluates the selected SecurityProfile TCP rules. The HTTP entry point runs after EPE/target selection and before router; HTTP profile evaluation and interleaved TCP rules stay in EPE. Both authorize the selected numerical endpoint before forwarding, including IP literals, DNS results, ServiceEntry endpoints and EPE overrides. An explicit denied IP fails without falling back to another address; hostname resolution can select another allowed answer.

Plaintext application-level CONNECT retains `ORIGINAL_DST`: the HTTP entry point checks and pins the original proxy IP without DNS or DFP capacity limits. HTTPS proxy connections resolve the outer SNI and use ORIGINAL_DST; fixed ServiceEntry proxy endpoints retain their original IP and port. These checks cover the actual proxy endpoint without restricting a tunnel target reached by the external proxy. An original address replaced by an allowed final target is not rejected at tunnel admission. Internal Porter, EPE and xDS connections are excluded.

DNS answers are cached independently of authorization decisions and rechecked for every new TCP connection or HTTP request. A refresh containing only forbidden addresses denies forwarding rather than reusing an older allowed address. HTTP authorization pins a full numeric IP:port in `envoy.network.transport_socket.original_dst_address` for ORIGINAL_DST without changing Host or TLS identity. HTTP denial returns 403; DNS lookup failure returns 503. The gateway no longer emits DFP `resolved_address_filter` or CIDR-derived cache names. Native forwarding no longer uses DFP. ServiceEntry, EPE and Rust exchange numeric targets through `agentio.route.upstream` string filter state. Rust writes the native address object only after final authorization. EPE returns its selected address as metadata. This address is request-scoped for HTTP, so concurrent HTTP/2 streams can select different upstreams.

HTTP restrictions are RDS per-filter configuration. After Envoy accepts a route update, new requests on existing HTTP/1 and HTTP/2 connections use the new policy. In-flight requests, including pending DNS, retain their snapshot. TCP restrictions are network-filter configuration and apply to new connections after listener updates; established connections are not revoked. Rejected configuration leaves the last accepted policy active. Both entry points share resolver generations by DNS name and settings, with two DNS worker threads per name in the loaded module. CIDR updates do not discard DNS cache entries or add threads. LDS/RDS cache-budget changes create a new generation with empty caches on the same runtime; unchanged configurations and in-flight queries retain their old generation. Retired generations are released with their last consumer. Each new resolver generation reads the current system DNS configuration once; existing generations do not watch changes. Process replacement reloads system DNS configuration for all consumers. Native `dnsCache.maxHosts` limits each generation's cached DNS records, evicting entries at capacity; `maxPendingRequests` limits waiting HTTP and TCP requests in that generation together, excluding cache hits. Old and new capacities coexist during configuration convergence. Completion and cancellation release admission slots. The removed `hostTtl` field no longer affects DNS behavior. Native answers expire according to DNS record TTL; legacy DFP uses a fixed 120-second idle lifetime. ORIGINAL_DST host maps and connection pools have separate lifetimes and are not bounded by DNS cache capacity.

Custom native gateway images must include the matching Rust dynamic library and HTTP per-route configuration support (the bundled Envoy 1.40.2 image does). Upgrade the gateway image and EPE before publishing the new configuration, since EPE must understand the native address-object attributes. Legacy waypoint gateways retain their existing behavior when no custom list is supplied; a custom list suppresses their resource variant because they cannot enforce it.

Operators can extend these restrictions with `AgentioConfig.egressAuthorization.deniedCIDRs`. Clearing the list retains the built-in ranges and cluster-derived IPs. EPE keeps ordered SecurityProfile TCP rules and target selection. The native gateway authorizes its selected target before forwarding. A denied fixed target does not fail over.
