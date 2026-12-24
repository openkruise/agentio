# FQDN resolution and DNS cache behavior

Use `egressPolicies.matchHosts` and TrafficPolicy FQDN peers for destinations with stable addresses, such as an internal API or a database endpoint that rarely changes IPs. The defaults reduce DNS traffic when a resolver returns short or zero TTLs.

The workload and `agentiod` resolve names independently. For rotating CDN addresses, DNS round robin, or failover within seconds, a workload may connect to a new IP before the policy includes it. Avoid relying on FQDN rules for uninterrupted access or immediate revocation in these cases.

## Policy DNS settings

The following settings apply to policy snapshots in the controller. They do not change the DNS client cache or gateway DNS resolution.

| Environment variable | Default | Effect |
| --- | --- | --- |
| `AGENTIO_DNS_ZERO_TTL` | `30s` | Keep a positive zero-TTL answer for this interval. Use `0s` to discard it immediately, even when a minimum or grace is configured. |
| `AGENTIO_DNS_MIN_TTL` | `30s` | Set a floor for nonzero positive TTLs. Longer TTLs remain unchanged. |
| `AGENTIO_DNS_STALE_TTL` | `10s` | Retain addresses for this additional interval if a refresh is queued, in progress, or failing. |

For example, a positive answer with a TTL of 0, 5, or 30 seconds normally triggers a refresh after 25–28 seconds. If all refreshes fail, the controller withdraws the addresses 40 seconds after the last successful answer. Each successful answer renews the lifetime, even if it returns the same IP with a zero TTL.

The floor and grace period can keep a reassigned IP in an allow or reject rule. Set all three variables to `0s` for strict DNS expiry. Data-plane propagation takes additional time.

## Refresh and withdrawal

`agentiod` resolves A and AAAA independently. A successful answer replaces the previous addresses for that family immediately. NODATA and NXDOMAIN clear that family's addresses without waiting for expiry or grace.

For effective TTLs below 10 seconds, refresh starts after 67–80% of the lifetime to leave time for the lookup. When a positive answer's TTL drops from nonzero to zero, a recursive cache may be about to expire. If zero-TTL retention is enabled, the controller queries again within 1.2 seconds. Repeated zero-TTL answers resume the configured refresh schedule.

Temporary errors retry independently per family after 1, 2, 4, 8, 16, then 30 seconds, plus host jitter of up to 20% (at most 3 seconds). For a cached positive answer, the first retry delay before jitter is capped at half the remaining TTL. During grace the cap uses half the remaining grace instead. Success resets the backoff. Failures never extend the withdrawal deadline.

The `dns-results` diagnostic collection records per-family errors.

Both `allow` and `reject` FQDN rules use only the remaining valid addresses. A failure does not broaden a `reject` rule to an entire address family. Consequently, if other rules allow the traffic, unknown or expired destination addresses may no longer be blocked by that FQDN reject rule. Use explicit CIDR rules when that DNS-dependent protection gap is unacceptable.
