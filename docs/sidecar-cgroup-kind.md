# Private cgroup sidecar test on kind

Tested on Linux 6.8.0-149-generic, amd64, cgroup v2 and a single-node
Kubernetes 1.32.2 kind cluster. The Agentio base was `3a8e14c234` and the
ztunnel base was `3a0ff8ac`. The final sidecar used the pinned Istio base
image, a Linux Go proxy-init binary and a Rust debug build of ztunnel.
The control plane used a freshly built agentiod binary on the 0.4.1
agentiod image. Images stayed on the test host.

## Reproduction

1. Build the pinned ztunnel with `docker/ztunnel-private-cgroup.patch` as
   in the shared ztunnel workflow. The patch matches the separate ztunnel
   worktree. Remove it and its cache key when updating the pin to a commit
   that includes these changes. The existing unpatched pin still uses owner
   exemptions in the dedicated firewall.
2. Load the agentiod, combined ztunnel and Python 3.12 slim images into a
   clean kind cluster. Install the sidecar chart with the matching images,
   `agentiod.injector.nativeSidecars=true` and
   `agentiod.injector.ztunnel.privateCgroup=true`. Label the client
   namespace `agentio.kruise.io/dataplane-mode=sidecar`.
3. Run HTTP on port 8080 and a UDP echo server on port 8081 in an uninjected
   namespace. Expose HTTP as a Service. Use the Service name for DNS tests
   and the server Pod IPs for direct policy probes. Run clients as UID/GID
   pairs 0/0, 1337/0, 0/1337 and 1337/1337. Open new sockets for each call.
4. Set the proxy-init backend with the Pod annotation
   `traffic.sidecar.agentio.kruise.io/native-nftables`. Set
   `agentiod.injector.ztunnel.firewallBackend` to `auto` for native nftables
   or `iptables` to force iptables. Check the backend in the proxy log.
   For UDP policy tests set `traffic.sidecar.agentio.kruise.io/reject-non-tcp`
   to `false` so the firewall alone decides whether to reject the packet.
5. Apply a namespaced TrafficPolicy selecting the clients, with a reject
   rule for the two destination Pod /32s followed by an allow rule for
   0.0.0.0/0. Repeat the UDP requests with the original source ports
   26000–26003. Stop only the sidecar via the kind node's CRI while
   sending continuous requests as 1337/1337. Check server logs as well as
   client responses. Delete the policy and repeat the original calls.

## Observations

| Check | Result |
| --- | --- |
| Webhook injection | One restartable init container. The first firewall apply completed before readiness. |
| DNS over TCP and UDP | The client resolved the HTTP Service on both transports. |
| TCP policy | All four identity pairs received HTTP 200, then a reset, then HTTP 200 after removal. |
| UDP policy | Both firewall backends allowed, rejected and allowed the same four tuples in sequence. |
| Sidecar restart under deny policy | 1,819 HTTP attempts across three clients and 1,588 UDP attempts across two clients. No tagged requests reached either server. All five application containers kept running. |
| Firewall disabled | PID 1 ran with UID/GID 1337, zero effective capabilities and no-new-privileges. |
| OpenKruise template | The rendered traffic-proxy fragment was applied to a Pod with Sandbox Manager disabled. DNS, HTTP allow, reject and recovery passed. No Sandbox controller was installed. |

The first UDP restart test exposed a gap during firewall cleanup. Keeping
the last policy in the network namespace closed that gap. A subsequent
probe reused a previously permitted UDP tuple after a policy change.
Private-cgroup firewall rules now reevaluate outgoing UDP datagrams while
preserving replies to inbound traffic.

This run covers IPv4 and a private cgroup namespace per container. It
does not establish compatibility with other kernels, shared cgroup roots,
IPv6, arm64 or an installed OpenKruise Sandbox controller.
