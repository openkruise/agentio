#!/bin/sh
set -eu

# The injector selects this entrypoint only for a private cgroup v2 sidecar.
export AGENTIO_EXCLUDE_OUTBOUND_CGROUPS=path:/
export AGENTIO_RECONCILE=true
export XTABLES_LOCKFILE=/tmp/xtables.lock
/usr/local/bin/proxy-init "$@"

if [ "${ENABLE_FIREWALL_RULES:-false}" = true ]; then
    exec /usr/local/bin/ztunnel proxy ztunnel
fi
# The container already runs with the proxy GID. Switching UID drops NET_ADMIN.
exec setpriv --reuid=1337 --keep-groups --no-new-privs /usr/local/bin/ztunnel proxy ztunnel
