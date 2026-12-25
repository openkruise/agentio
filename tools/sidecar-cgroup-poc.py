"""Run on Linux cgroup v2: sudo unshare -mn python3 sidecar-cgroup-poc.py /tmp/proxy-init nft|ipt|legacy"""
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


def serve(sock, label):
    while True:
        if sock.type == socket.SOCK_STREAM:
            conn, _ = sock.accept()
            with conn:
                conn.sendall(label)
        else:
            _, addr = sock.recvfrom(32)
            sock.sendto(label, addr)


def listen(label, ports):
    for kind, port in ports:
        sock = socket.socket(socket.AF_INET, kind)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1" if label == b"capture" else target, port))
        if kind == socket.SOCK_STREAM:
            sock.listen()
        threading.Thread(target=serve, args=(sock, label), daemon=True).start()


tcp, udp = socket.SOCK_STREAM, socket.SOCK_DGRAM
ports = [(tcp, 8080), (tcp, 53), (udp, 53), (udp, 8081)]
target = "192.0.2.2"


def probe(kind, port):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(0.02 if sys.argv[1] == "watch" else 0.5)
        try:
            s.connect((target, port))
            if kind == udp:
                s.send(b"test")
            return s.recv(32)
        except (ConnectionRefusedError, ConnectionResetError, PermissionError, TimeoutError):
            return b"blocked"


def check(proxy):
    result = [probe(*p) for p in ports]
    print(os.getuid(), os.getgid(), result, flush=True)
    expected = [b"direct"] * 4 if proxy else [b"capture"] * 3 + [b"blocked"]
    if result != expected:
        raise SystemExit("unexpected packet delivery")


if sys.argv[1] == "peer":
    listen(b"direct", ports)
    print("ready", flush=True)
    threading.Event().wait()
if sys.argv[1] == "app":
    check(False)
    sys.exit()
if sys.argv[1] == "proxy":
    listen(b"capture", [(tcp, 15001), (tcp, 15053), (udp, 15053)])
    check(True)
    sys.stdin.readline()
    sys.exit()
if sys.argv[1] == "watch":
    pair = ports[int(sys.argv[2])]
    samples = 0
    while not select.select([sys.stdin], [], [], 0)[0]:
        if probe(*pair) == b"direct":
            raise SystemExit(f"direct connection during restart: {pair}")
        samples += 1
        if samples == 1:
            print("watching", flush=True)
    print(pair, samples, "restart probes", flush=True)
    sys.exit()

binary, backend = sys.argv[1:]
if backend != "nft":
    os.environ["AGENTIO_FORCE_IPTABLES_BINARY"] = {"ipt": "nft", "legacy": "legacy"}[backend]
if os.stat("/proc/self/ns/net") == os.stat("/proc/1/ns/net"):
    raise SystemExit("run inside unshare -n")
run = subprocess.check_call
peer = f"peer-{os.getpid()}"
root = Path(tempfile.mkdtemp(dir="/sys/fs/cgroup"))
proxy, app = root / "proxy", root / "app"
script = [sys.executable, os.path.abspath(__file__)]
watches = []
run(["ip", "netns", "add", peer])
try:
    app.mkdir()
    run(["ip", "link", "add", "eth0", "type", "veth", "peer", "name", "remote", "netns", peer])
    run(["ip", "addr", "add", "192.0.2.1/24", "dev", "eth0"])
    for dev in ("lo", "eth0"):
        run(["ip", "link", "set", dev, "up"])
    run(["ip", "-n", peer, "addr", "add", target + "/24", "dev", "remote"])
    run(["ip", "-n", peer, "link", "set", "remote", "up"])
    counter = ["ip", "netns", "exec", peer, "nft"]
    run([*counter, "add table inet audit; add chain inet audit input { type filter hook input priority 0; }",
         "; add rule inet audit input tcp flags & syn == syn counter; add rule inet audit input meta l4proto udp counter"])
    server = subprocess.Popen(["ip", "netns", "exec", peer, *script, "peer"], stdout=subprocess.PIPE)
    if server.stdout.readline() != b"ready\n":
        raise SystemExit("peer failed")
    app_cmd = ["bash", "-ec", 'echo $$ > "$0/cgroup.procs"; exec "$@"', str(app)]
    for generation in range(2):
        proxy.mkdir()
        print(backend, "proxy cgroup", proxy.stat().st_ino, flush=True)
        child = subprocess.Popen(["bash", "-ec", 'echo $$ > "$0/cgroup.procs"; exec unshare -Cm bash -ec "$@"',
             str(proxy), """
             umount -l /sys/fs/cgroup
             mount -t cgroup2 none /sys/fs/cgroup
             mount -o remount,bind,ro /sys/fs/cgroup
             test "$(cat /proc/self/cgroup)" = "0::/"
             export AGENTIO_EXCLUDE_OUTBOUND_CGROUPS=path:/ AGENTIO_RECONCILE=true
             export AGENTIO_NATIVE_NFTABLES="$1"
             install_rules() {
                 "$0" -i '*' --redirect-dns --capture-all-dns --reject-non-tcp
             }
             if [ "$2" = 1 ] && [ "$1" = false ] && [ -n "$3" ]; then
                 fault=$(mktemp -d)
                 restore=iptables-$AGENTIO_FORCE_IPTABLES_BINARY-restore
                 ln -s /usr/bin/false "$fault/$restore"
                 if PATH="$fault:$PATH" install_rules; then exit 1; fi
                 unlink "$fault/$restore"
                 rmdir "$fault"
                 iptables-$AGENTIO_FORCE_IPTABLES_BINARY-save | grep 'agentio-sidecar-install.*DROP' >&2
             fi
             install_rules
             shift 3
             exec "$@"
             """, binary, str(backend == "nft").lower(), str(generation),
             os.getenv("TEST_RESTORE_FAILURE", ""), *script, "proxy"],
             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        result = child.stdout.readline()
        if not result:
            raise SystemExit("proxy failed")
        print("proxy", result.decode(), flush=True)
        for watch in watches:
            print(watch.communicate()[0].decode().strip())
            if watch.returncode:
                raise SystemExit("restart check failed")
        for uid, gid in [(0, 0), (1337, 0), (0, 1337), (1337, 1337)]:
            run([*app_cmd, "setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", *script, "app"])
        if not generation:
            for i in range(len(ports)):
                watch = subprocess.Popen([*app_cmd, *script, "watch", str(i)],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                watches.append(watch)
                if not watch.stdout.readline():
                    raise SystemExit("watch failed")
        child.stdin.close()
        if child.wait():
            raise SystemExit("proxy failed")
        proxy.rmdir()
    stats = subprocess.check_output([*counter, "list", "table", "inet", "audit"], text=True)
    print(stats)
    # Only the two new proxy processes should reach the peer, twice per protocol.
    if stats.count("counter packets 4 ") != 2:
        raise SystemExit("unexpected traffic at peer")
finally:
    for watch in watches:
        if watch.poll() is None:
            watch.communicate()
    if "child" in globals() and child.poll() is None:
        child.terminate()
        child.wait()
    if "server" in globals():
        server.terminate()
        server.wait()
    run(["ip", "netns", "del", peer])
    for directory in (proxy, app, root):
        if directory.exists():
            directory.rmdir()
