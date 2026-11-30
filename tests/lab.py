"""Network-namespace lab shared by the interop tests and the benchmarks (run as root).

    c (client) ─ca──ra─┐                ┌─rs──sr─ s (server, 192.168.9.2:51820)
               ─cb──rb─┤  r (router)  ──┤
    f (flood)  ─fr──rf─┘                └ (tc / MTU knobs live on rs)

    c: 192.168.1.2 via ca (default) and 192.168.2.2 via cb (used to roam)
    tunnel: c 10.9.0.2/24  <->  s 10.9.0.1/24, MTU 1420

Each endpoint can be nano-wg ("nwg"), kernel WireGuard ("kernel") or wireguard-go ("wggo").
All three are configured from the same wg(8)-format file.
"""
import json
import os
import subprocess
import tempfile
import time

BIN = os.environ.get("NWG_BIN", "/home/chiku/nwg-bin")
WG = os.environ.get("WG", "wg")
WGGO = os.environ.get("WGGO", "wireguard")
NAMESPACES = ["c", "r", "s", "f"]
SERVER_UNDERLAY = "192.168.9.2"
PORT = 51820
TUN_MTU = 1420


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}\nexit {r.returncode}\n{r.stdout}{r.stderr}")
    return r.stdout


def nsx(ns, cmd, **kw):
    return sh(f"ip netns exec {ns} {cmd}", **kw)


def topo_down():
    for ns in NAMESPACES:
        sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -9", check=False)
    time.sleep(0.2)
    for ns in NAMESPACES:
        sh(f"ip netns del {ns}", check=False)


def topo_up(wan_mtu=1500):
    topo_down()
    for ns in NAMESPACES:
        sh(f"ip netns add {ns}")
        nsx(ns, "ip link set lo up")
    links = [("c", "ca", "r", "ra", "192.168.1"), ("c", "cb", "r", "rb", "192.168.2"),
             ("f", "fr", "r", "rf", "192.168.3"), ("s", "sr", "r", "rs", "192.168.9")]
    for a, ia, b, ib, net in links:
        sh(f"ip link add {ia} netns {a} type veth peer name {ib} netns {b}")
        host = "2" if a != "r" else "1"
        nsx(a, f"ip addr add {net}.2/24 dev {ia}")
        nsx(b, f"ip addr add {net}.1/24 dev {ib}")
        nsx(a, f"ip link set {ia} up")
        nsx(b, f"ip link set {ib} up")
    nsx("r", "sysctl -qw net.ipv4.ip_forward=1")
    nsx("c", "ip route add default via 192.168.1.1")
    nsx("f", "ip route add default via 192.168.3.1")
    nsx("s", "ip route add default via 192.168.9.1")
    if wan_mtu != 1500:
        nsx("r", f"ip link set rs mtu {wan_mtu}")
        nsx("s", f"ip link set sr mtu {wan_mtu}")


def genkey():
    priv = sh(f"{BIN}/nwg genkey").strip()
    pub = sh(f"{BIN}/nwg pubkey", input=priv + "\n").strip()
    return priv, pub


class Keys:
    def __init__(self):
        self.c_priv, self.c_pub = genkey()
        self.s_priv, self.s_pub = genkey()


def write_conf(path, priv, peer_pub, allowed, endpoint=None, port=None, keepalive=None, psk=None):
    lines = ["[Interface]", f"PrivateKey = {priv}"]
    if port:
        lines.append(f"ListenPort = {port}")
    lines += ["", "[Peer]", f"PublicKey = {peer_pub}", f"AllowedIPs = {allowed}"]
    if endpoint:
        lines.append(f"Endpoint = {endpoint}")
    if keepalive:
        lines.append(f"PersistentKeepalive = {keepalive}")
    if psk:
        lines.append(f"PresharedKey = {psk}")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


class Endpoint:
    """One WireGuard interface in a namespace, of a given implementation."""

    def __init__(self, ns, impl, iface, conf, addr, workdir, nwg_args=""):
        self.ns, self.impl, self.iface, self.addr = ns, impl, iface, addr
        self.proc = None
        self.log = os.path.join(workdir, f"{ns}-{impl}.log")
        self.stats = os.path.join(workdir, f"{ns}-{impl}.stats.json")
        with open(self.log, "w") as logf:
            self._start(conf, logf, nwg_args)
        nsx(ns, f"ip addr add {addr} dev {iface}")
        nsx(ns, f"ip link set {iface} mtu {TUN_MTU} up")

    def _start(self, conf, logf, nwg_args):
        ns, impl, iface = self.ns, self.impl, self.iface
        if impl == "kernel":
            nsx(ns, f"ip link add {iface} type wireguard")
            nsx(ns, f"{WG} setconf {iface} {conf}")
        elif impl == "nwg":
            self.proc = subprocess.Popen(
                f"exec ip netns exec {ns} {BIN}/nwg up -i {iface} -c {conf} -stats {self.stats} {nwg_args}",
                shell=True, stdout=logf, stderr=subprocess.STDOUT)
            self._wait_link()
        elif impl == "wggo":
            self.proc = subprocess.Popen(
                f"exec ip netns exec {ns} env WG_PROCESS_FOREGROUND=1 LOG_LEVEL=error {WGGO} -f {iface}",
                shell=True, stdout=logf, stderr=subprocess.STDOUT)
            self._wait_link()
            for _ in range(50):
                if os.path.exists(f"/var/run/wireguard/{iface}.sock"):
                    break
                time.sleep(0.05)
            nsx(ns, f"{WG} setconf {iface} {conf}")
        else:
            raise ValueError(impl)

    def _wait_link(self):
        for _ in range(100):
            if nsx(self.ns, f"ip link show {self.iface}", check=False):
                return
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.impl} exited: {open(self.log).read()}")
            time.sleep(0.05)
        raise RuntimeError(f"{self.impl}: interface {self.iface} never appeared")

    def read_stats(self):
        try:
            with open(self.stats) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def pid(self):
        return self.proc.pid if self.proc else None

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            time.sleep(0.2)  # nwg writes final stats on SIGTERM
        nsx(self.ns, f"ip link del {self.iface}", check=False)


class Tunnel:
    """Client in c, server in s, chosen implementations; underlay already up."""

    def __init__(self, client_impl, server_impl, keys=None, client_args="", server_args="",
                 keepalive=None, psk=None):
        self.dir = tempfile.mkdtemp(prefix="nwg-")
        k = keys or Keys()
        self.keys = k
        cc, sc = os.path.join(self.dir, "c.conf"), os.path.join(self.dir, "s.conf")
        write_conf(cc, k.c_priv, k.s_pub, "10.9.0.0/24", endpoint=f"{SERVER_UNDERLAY}:{PORT}",
                   keepalive=keepalive, psk=psk)
        write_conf(sc, k.s_priv, k.c_pub, "10.9.0.2/32", port=PORT, psk=psk)
        self.server = Endpoint("s", server_impl, "wgs", sc, "10.9.0.1/24", self.dir, server_args)
        self.client = Endpoint("c", client_impl, "wgc", cc, "10.9.0.2/24", self.dir, client_args)

    def stop(self):
        self.client.stop()
        self.server.stop()


def ping(ns, dst, count=3, size=56, timeout=10, df=False, interval=0.2):
    opt = "-M do" if df else ""
    r = sh(f"ip netns exec {ns} ping -n -q -c {count} -i {interval} -W 1 -w {timeout} -s {size} {opt} {dst}",
           check=False)
    for line in r.splitlines():
        if "received" in line:
            return int(line.split(",")[1].split()[0])
    return 0
