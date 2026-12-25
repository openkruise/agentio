# Proxy initialization

`cmd/proxy-init` installs Agentio REDIRECT rules before a workload starts. It runs inside the Pod network namespace or inside a VM guest alongside ztunnel. It does not enter a namespace from a host path. TPROXY and policy routing are not supported.

The rule generators were adapted from the `release-0.1` Istio tools at source commit `79734fe48c`, including this project's DNS ordering and non-TCP patches. Original copyright and license notices are retained. The binary does not import Istio packages. Agentio owns `AGENTIO_*` iptables chains and the native nftables `agentio-proxy-{nat,raw,mangle,filter}` tables.

## Configuration

CLI flags use lowercase words separated by hyphens, without a project prefix. Environment names use `AGENTIO_` followed by the uppercase flag name with `-` replaced by `_`, except `--outbound-capture-port` / `-p`, which remains command-line only as in upstream. Flags override environment variables. `INVALID_DROP` remains the sole legacy alias: precedence is CLI, then `INVALID_DROP`, then `AGENTIO_DROP_INVALID`, then the default. Run `proxy-init --help` for the full list.

The supported REDIRECT path follows Istio's error handling, including best-effort probe and guardrail cleanup, validation socket cleanup, and dry-run output files. Invalid environment flag values follow upstream `BindEnv` behavior rather than aborting configuration loading; invalid command-line values still fail. The migration retains upstream backend-selection fixes. Agentio names, the removed TPROXY mode, and the explicitly configured DNS ordering and non-TCP policy remain intentional differences.

Dry-run also follows upstream behavior: the iptables backend generates rules without applying them, while native nftables still uses the real backend even with `--dry-run`. Use an isolated network namespace for native nftables experiments, or `--skip-rule-apply` to skip installation. `AGENTIO_NETWORK_NAMESPACE` supplies CNI execution context rather than entering a namespace; start proxy-init inside the target namespace. With native nftables selected, `AGENTIO_FORCE_IPTABLES_BINARY` is ignored by the selected backend.

| Environment | Flag | Default | Behavior |
| --- | --- | --- | --- |
| `AGENTIO_NATIVE_NFTABLES` | `--native-nftables` | `false` | Use native nftables. Failure is reported without backend fallback. |
| `AGENTIO_PRESERVE_VIRTUAL_INTERFACE_LOCAL_TRAFFIC` | `--preserve-virtual-interface-local-traffic` | `false` | Keep local TCP on trusted virtual interfaces out of proxy capture. Requires native nftables and `-k`. |
| `AGENTIO_FORCE_IPTABLES_BINARY` | `--force-iptables-binary` | empty | Select `legacy` or `nft` explicitly for the iptables backend. |
| `AGENTIO_NATIVE_NFTABLES_OUTPUT_PRIORITY` | `--native-nftables-output-priority` | `-100` | Signed 32-bit priority greater than `-200`; custom values require native nftables. |
| `AGENTIO_REJECT_NON_TCP` | `--reject-non-tcp` | `false` | Capture all TCP/UDP port 53 DNS and reject other non-TCP output, with the exceptions below. |
| `AGENTIO_REDIRECT_DNS` | `--redirect-dns` | `false` | Enable DNS capture for the configured resolvers. |
| `AGENTIO_CAPTURE_ALL_DNS` | `--capture-all-dns` | `false` | Match any destination on port 53 when DNS capture is enabled. |

Traffic selection and operational options use the same naming rules:

| Flag | Environment | Purpose |
| --- | --- | --- |
| `--outbound-capture-port` / `-p` | None; CLI only | Outbound TCP proxy port, default `15001`. |
| `--inbound-capture-port` / `-z` | `AGENTIO_INBOUND_CAPTURE_PORT` | Inbound TCP proxy port, default `15006`. |
| `--inbound-tunnel-port` / `-e` | `AGENTIO_INBOUND_TUNNEL_PORT` | Bypass inbound interception for the HBONE port, default `15008`. |
| `--proxy-uid` / `-u` | `AGENTIO_PROXY_UID` | Proxy UID exempt from application interception. |
| `--proxy-gid` / `-g` | `AGENTIO_PROXY_GID` | Proxy GID. Defaults to the proxy UID only without cgroup selection. |
| `--interception-mode` / `-m` | `AGENTIO_INTERCEPTION_MODE` | Only `REDIRECT` is supported. |
| `--include-inbound-ports` / `-b` | `AGENTIO_INCLUDE_INBOUND_PORTS` | Inbound ports to capture, or `*`. |
| `--exclude-inbound-ports` / `-d` | `AGENTIO_EXCLUDE_INBOUND_PORTS` | Inbound ports excluded from wildcard capture. |
| `--include-outbound-ip-ranges` / `-i` | `AGENTIO_INCLUDE_OUTBOUND_IP_RANGES` | Destination CIDRs to capture, or `*`. |
| `--exclude-outbound-ip-ranges` / `-x` | `AGENTIO_EXCLUDE_OUTBOUND_IP_RANGES` | Destination CIDRs excluded from capture. |
| `--include-outbound-cgroups` | `AGENTIO_INCLUDE_OUTBOUND_CGROUPS` | Limit local output capture to the selected cgroups. |
| `--exclude-outbound-cgroups` | `AGENTIO_EXCLUDE_OUTBOUND_CGROUPS` | Exempt the selected cgroups from local output capture. |
| `--include-outbound-ports` / `-q` | `AGENTIO_INCLUDE_OUTBOUND_PORTS` | Outbound ports explicitly included in capture. |
| `--exclude-outbound-ports` / `-o` | `AGENTIO_EXCLUDE_OUTBOUND_PORTS` | Outbound ports excluded from capture. |
| `--exclude-interfaces` / `-c` | `AGENTIO_EXCLUDE_INTERFACES` | Interfaces excluded from capture. |
| `--reroute-virtual-interfaces` / `-k` | `AGENTIO_REROUTE_VIRTUAL_INTERFACES` | Interfaces whose incoming traffic is treated as outbound. |
| `--drop-invalid` | `AGENTIO_DROP_INVALID`, legacy alias `INVALID_DROP` | Drop INVALID packets. |
| `--dual-stack` | `AGENTIO_DUAL_STACK` | Detect addresses for dual-stack capture. |
| `--dry-run` / `-n` | `AGENTIO_DRY_RUN` | Use the selected backend's dry-run behavior described above. |
| `--skip-rule-apply` | `AGENTIO_SKIP_RULE_APPLY` | Skip rule installation. |
| `--run-validation` | `AGENTIO_RUN_VALIDATION` | Validate interception after initialization. |
| `--iptables-probe-port` | `AGENTIO_IPTABLES_PROBE_PORT` | Validation listener port, default `15002`. |
| `--probe-timeout` | `AGENTIO_PROBE_TIMEOUT` | Validation timeout, default `5s`. |
| `--network-namespace` | `AGENTIO_NETWORK_NAMESPACE` | CNI execution context; does not enter a namespace. |
| `--cni-mode` | `AGENTIO_CNI_MODE` | Use host-filesystem/Pod-network execution semantics. |
| `--reconcile` | `AGENTIO_RECONCILE` | Reconcile existing incompatible rules. |
| `--cleanup-only` | `AGENTIO_CLEANUP_ONLY` | Clean rules without installing new ones. |
| `--force-apply` | `AGENTIO_FORCE_APPLY` | Force rule application despite detected existing state. |
| `--log-output-level` | `AGENTIO_LOG_OUTPUT_LEVEL` | Log level, default `default:info`. |
| `--log-as-json` | `AGENTIO_LOG_AS_JSON` | Emit JSON logs. |

The following settings remain environment-only:

| Environment | Default | Purpose |
| --- | --- | --- |
| `AGENTIO_INCLUDE_OUTBOUND_OWNER_GROUPS` | `*` | Process groups whose outgoing traffic is captured. |
| `AGENTIO_EXCLUDE_OUTBOUND_OWNER_GROUPS` | empty | Process groups excluded when the include value is `*`. |
| `AGENTIO_OUTBOUND_IPV4_LOOPBACK_CIDR` | `127.0.0.1/32` | Loopback destination range used for application traffic. |
| `AGENTIO_PROXY_USER` | `agentio-proxy` | Username used to find a default proxy UID when `-u` is omitted; lookup failure falls back to `1337`. |
| `AGENTIO_DRY_RUN_FILE_PATH` | empty | File for the iptables dry-run rule output. |

These are the canonical names for the new standalone binary. Earlier PR versions' unprefixed variables, old `--agentio-*` flags, `--envoy-port`, `--kube-virt-interfaces`, and log flags with underscores are not accepted as aliases. `ISTIO_META_DNS_CAPTURE`, `AGENTIO_META_DNS_CAPTURE`, and `ISTIO_DUAL_STACK` are not init configuration inputs. Existing short flags remain available. Diagnostics report the effective configuration; detected addresses and resolvers are outputs rather than environment settings.

`AGENTIO_REJECT_NON_TCP` forces DNS capture before interface, port, CIDR and owner-group exclusions. It preserves redirected loopback UDP DNS, proxy UID/GID UDP upstream DNS to port 53, proxy replies from port 15053, and ICMPv6 types 1–4, 130–136 and 143. It does not filter inbound traffic. Reserve the proxy UID/GID for ztunnel; applications using those credentials share its DNS exceptions. ztunnel must separately enable its DNS listener on TCP/UDP port 15053.

For kube-proxy native nftables Service DNAT at OUTPUT priority `-100`, use:

```sh
AGENTIO_NATIVE_NFTABLES=true \
AGENTIO_NATIVE_NFTABLES_OUTPUT_PRIORITY=-101 \
AGENTIO_REJECT_NON_TCP=true \
proxy-init -u 1337 -g 1337 -m REDIRECT -i '*' -b '*'
```

The iptables variants cannot configure a custom base-chain priority. Detection checks executable versions, existing rules and an actual kernel rule operation in the current namespace, rather than comparing kernel version numbers. Native nftables validates and applies its transaction through `nft`.

Backend detection counts actual `-A` / `-I` rules rather than empty table headers, incorporating the fix from [Istio #61024](https://github.com/istio/istio/pull/61024). This prevents capability probes from changing the selected backend on a later initialization in the same namespace.

Changing configuration requires a fresh Pod/Sandbox network namespace or a fresh VM network setup before application startup. This release does not hot-update live connections, migrate conntrack entries, or clean legacy `ISTIO_*` chains. Do not install both generations into an existing namespace.

## Outbound cgroup selection

Use `--include-outbound-cgroups` and `--exclude-outbound-cgroups` (or
`AGENTIO_INCLUDE_OUTBOUND_CGROUPS` and `AGENTIO_EXCLUDE_OUTBOUND_CGROUPS`) to select
locally created sockets. Write the type once per list. If both lists are set,
they must use the same type.

- For cgroup v1, `classid:1048577,0x100002` matches either net_cls classid.
  IDs are 32-bit decimal or hexadecimal integers with a `0x` prefix for hex.
- For cgroup v2, `path:sandbox/system,sandbox/proxy` matches either subtree,
  including descendants. Use existing paths relative to the visible cgroup2
  root. Components can contain letters, digits, dots, underscores, hyphens,
  colons, plus and @. Leading `path:` and `classid:` are reserved for the type.

Each list ignores duplicates, including equivalent decimal and hexadecimal
IDs. For example, either of these configurations can select application traffic
while excluding a proxy group.

```sh
# v1
--include-outbound-cgroups classid:1,2,3 --exclude-outbound-cgroups classid:3

# v2
--include-outbound-cgroups path:sandbox/work,sandbox/jobs --exclude-outbound-cgroups path:sandbox/work/system
```

Exclusions win. With an empty include list, all other sockets are eligible.
With an include list, at least one selector must match. Eligible traffic follows
the existing port, CIDR and explicit owner-group policies.

When either cgroup list is configured, proxy UID and GID exemptions are
independent and have no defaults. If the proxy shares a selected cgroup with
the application, pass its UID or GID explicitly to prevent a redirect loop.

```sh
# Exempt only UID 1337 within the selected cgroup.
--include-outbound-cgroups classid:1 --proxy-uid 1337
```

Earlier versions ignored explicit proxy IDs in cgroup mode. Remove those
flags or environment variables to keep cgroup-only selection when upgrading.
With both cgroup lists empty, the usual proxy UID and GID defaults still apply.

Cgroup selection covers local TCP redirection, DNS capture and outbound
non-TCP rejection. Inbound and forwarded packets keep their existing rules.

The caller creates the groups and places processes in them before they open
sockets. The optional `--run-validation` probe opens its connection from
proxy-init itself, so run it from a cgroup eligible for capture.

For iptables (legacy or nft frontend), pass `--reconcile` when reinstalling
v2 selectors in an existing namespace. Recreating the same path creates a new
kernel object. Native nftables resolves paths when installing its transaction.

Native nftables requires cgroup v2 mounted at `/sys/fs/cgroup` for path
selectors. A hybrid layout with v2 under `/sys/fs/cgroup/unified` does not
work. In a private cgroup namespace rooted below the host root, the kernel
also needs [relative socket cgroup levels](https://github.com/torvalds/linux/commit/7f3287db654395f9c5ddd246325ff7889f550286)
or a backport. Without this fix, a rule can install successfully and never
match the intended sockets. Verify capture and proxy exclusion from the target
namespace before deployment. Use iptables with `xt_cgroup --path` where
available if the native nftables requirements are unmet.

## Injection and sandbox charts

The standalone chart exposes:

```yaml
agentiod:
  injector:
    proxyInit:
      nativeNftables: true
      natOutputPriority: "-101"
      rejectNonTCP: true
```

These values also seed the generated OpenKruise sandbox-controller `agentio.trafficProxy` configuration. Rebuild the integration bundle after changing the source chart. In the exported sandbox-controller chart the same fields are `agentio.trafficProxy.nativeNftables`, `natOutputPriority`, and `rejectNonTCP`.

Standalone Pod overrides use `traffic.sidecar.agentio.kruise.io/native-nftables`, `traffic.sidecar.agentio.kruise.io/nat-output-priority`, and `traffic.sidecar.agentio.kruise.io/reject-non-tcp`. Traffic selection annotations use the `traffic.sidecar.agentio.kruise.io/` prefix. Interception and status port are `sidecar.agentio.kruise.io/interception-mode` and `sidecar.agentio.kruise.io/status-port`.

Agentio annotation suffixes use lowercase words separated by hyphens. Under `traffic.sidecar.agentio.kruise.io/`, the traffic selection keys are:

| Annotation suffix | Purpose |
| --- | --- |
| `include-outbound-ip-ranges` | Destination CIDRs to capture, or `*`. |
| `exclude-outbound-ip-ranges` | Destination CIDRs excluded from capture. |
| `include-inbound-ports` | Inbound TCP ports to capture, or `*`. |
| `exclude-inbound-ports` | Inbound TCP ports excluded from capture. |
| `include-outbound-ports` | Outbound TCP ports explicitly included in capture. |
| `exclude-outbound-ports` | Outbound TCP ports excluded from capture. |
| `exclude-interfaces` | Interfaces excluded from capture. |
| `reroute-virtual-interfaces` | Interfaces whose incoming traffic is treated as outbound. |
| `kubevirt-interfaces` | Alternative virtual-interface input; `reroute-virtual-interfaces` takes precedence. |

The earlier Agentio camelCase annotation spellings are no longer read. Helm values keep their existing camelCase field names.

The pinned external CNI still requires its legacy traffic/status annotations; the injector projects Agentio inputs into those keys only when CNI is enabled. That CNI owns traffic capture in its mode; proxy-init performs validation only. These proxy-init options therefore target init-container / guest-local capture. Existing ztunnel protocol environment variables remain governed by the pinned ztunnel binary and are not renamed by this migration.

### Local TCP traffic on virtual interfaces

To preserve local TCP connections while capturing outbound traffic from guests or nested containers, set these variables on the proxy-init container. This example selects two routed interfaces.

```sh
AGENTIO_NATIVE_NFTABLES=true
AGENTIO_REROUTE_VIRTUAL_INTERFACES='veth0,tap*'
AGENTIO_PRESERVE_VIRTUAL_INTERFACE_LOCAL_TRAFFIC=true
```

For Docker-in-Docker, use `docker0,br-*` instead. The list supplied by `-k` or `AGENTIO_REROUTE_VIRTUAL_INTERFACES` must contain at least one name or prefix. In this mode, a trailing `+` is equivalent to `*`. Patterns are limited to 15 bytes and accept letters, digits, dots, underscores and hyphens with an optional final wildcard. Bare wildcards are rejected. Setting `-k` alone keeps the existing capture behavior.

For TCP arriving on a selected interface, nftables checks whether the destination belongs to the parent network namespace (including its Pod IP) or routes through any selected interface. These connections skip Agentio capture, as do parent connections routed through a selected interface. Normal kernel forwarding, firewall and network isolation rules still apply. Other destinations follow the configured outbound rules.

Proxy-init groups the interface patterns in anonymous nftables sets. The two FIB rules cover the full list, so their counters aggregate matches across interfaces.

**Only select trusted, local-facing interfaces.** This option covers all local TCP listeners and every destination routed through the selected interfaces. A tunnel or uplink can also route remote destinations. In managed environments the injector must restrict which interfaces a workload can select.

In this mode Agentio runs NAT PREROUTING at priority `-101`, before standard destination NAT at `-100`. External connections remain subject to inbound capture while local connections can reach published ports. The configured OUTPUT priority is unchanged.

## Experimental sidecar cgroup root

Use `AGENTIO_EXCLUDE_OUTBOUND_CGROUPS=path:/` alone only in a private
cgroup v2 namespace reserved for the proxy container. Run proxy-init with
`AGENTIO_RECONCILE=true` before starting the proxy in that same cgroup.
The iptables matcher resolves `--path /` at installation. Native nftables
uses `socket cgroupv2 level 0 "/"` and requires namespace-relative levels.
The [sidecar chart option](../../manifests/charts/README.md#private-cgroup-v2-sidecars)
selects this mode explicitly. The default remains disabled.

Both match the entire subtree. The installer rejects a non-root membership,
a host hierarchy root and visible child groups. A membership of `0::/`
alone cannot prove isolation. The runtime must keep all user processes out
of this subtree for its entire lifetime, including future children. A shared
root with an application descendant matched the exemption in the packet
test before the child check was added. Never infer this mode from the
membership string alone.

For this selector, iptables leaves an OUTPUT drop rule tagged
`agentio-sidecar-install` in place if restore fails. Retry the same installation
to release it after success. Native nftables updates the tables in a transaction.
Readiness alone cannot stop an existing application during a sidecar restart.

### Packet test

On a Linux cgroup v2 test host with Python 3, iproute2, util-linux, nftables
and both iptables frontends, build the Linux binary and run from the repo root.
The binary and test script must be accessible to UID 1337.

```sh
go build -o /tmp/proxy-init ./cmd/proxy-init
for backend in nft ipt legacy; do
  sudo unshare -mn python3 tools/sidecar-cgroup-poc.py /tmp/proxy-init "$backend" || exit 1
done
for backend in ipt legacy; do
  sudo env TEST_RESTORE_FAILURE=1 unshare -mn python3 tools/sidecar-cgroup-poc.py /tmp/proxy-init "$backend" || exit 1
done
```

The test uses an isolated IPv4 link and a read-only cgroup mount. It runs
the real proxy-init and a socket responder in the proxy group. A sibling
group tests UID/GID 0 and 1337 independently. TCP 8080 and TCP/UDP 53 must
reach local listeners, UDP 8081 must be blocked, and only the two proxy
generations may reach the peer. Peer counters check for escaped packets
even if no response arrives. The failure test makes one iptables restore
fail during reinstallation and checks the guard and subsequent recovery.
All three backends passed on Linux 6.8.0-149-generic. This test does not
exercise ztunnel's separate firewall, Kubernetes startup probes or IPv6.

## Firewall ordering and verification

The pinned ztunnel firewall can install an OUTPUT filter at priority `-150`. An attached policy that rejects UDP DNS there can run before NAT at `-101`. Allow application UDP port 53 in that earlier policy. Changing NAT priority alone is insufficient: NAT lookup priorities do not necessarily move the surrounding NAT hook ahead of an independently registered filter on every supported kernel. The Linux 5.15 packet test confirms that an earlier rejecting filter still wins. OUTPUT may also carry the original interface before rerouting, so an `oif lo` exception is insufficient. Proxy-init matches the translated loopback address plus DNAT state. Check the actual ztunnel policy; proxy-init cannot override another chain's reject. The preserved ICMPv6 types also require permission in other firewalls. Guest DHCP renewal is not exempted by `AGENTIO_REJECT_NON_TCP`.

```sh
make build.proxy-init
make test.proxy-init
# Linux with root/namespace capabilities, iptables, nft, ip and unshare:
make test.integration.proxy-init
```

The Linux tests include kernel installation/cleanup, a Service DNAT chain registered before capture, and a DNS backend in another network namespace. They reproduce failure with Service DNAT ordered first and verify TCP/UDP DNS through UID/GID 1337, upstream Service DNAT, reverse NAT and reverse REDIRECT, plus non-DNS UDP rejection.

`make test.integration.proxy-init.kind` builds an isolated two-node Kubernetes 1.32.2 cluster using native nftables kube-proxy (requires kind 0.27 or newer). It tests native nftables, iptables-nft and legacy iptables in ordinary Pods, and native nftables in a host-network Pod sharing kube-proxy's OUTPUT hook. A test DNS sidecar forwards to the real CoreDNS Service. Logs and rules are retained under the printed artifact directory; the test cluster is deleted on exit.

These tests do not deploy the real ztunnel, exercise live ztunnel policy updates, or run a VM/KubeVirt guest. The packet tests currently exercise IPv4; IPv6 rules are covered by rule-generation and kernel-installation tests.

Verified on `my-ecs` with Linux 5.15.0-117-generic, nftables 1.0.2, iptables 1.8.7 and kind 0.27.0 / Kubernetes 1.32.2. All four kind scenarios passed UDP/TCP DNS forwarding to CoreDNS and non-DNS UDP rejection. The separate network-namespace test reproduced the Service-DNAT-first failure and passed with capture priority `-101`.
