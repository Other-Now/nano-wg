"""Integration tests: nano-wg against kernel WireGuard and wireguard-go in network namespaces.

Run as root:  scripts/root.sh python3 -m unittest -v tests.test_interop
"""
import hashlib
import json
import os
import socket
import subprocess
import threading
import time
import unittest

from tests import lab

ROOT = os.geteuid() == 0


def http_server(ns, bind, port, directory):
    p = subprocess.Popen(f"exec ip netns exec {ns} python3 -m http.server --bind {bind} {port} --directory {directory}",
                         shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if lab.nsx(ns, f"ss -ltn 'sport = :{port}'", check=False).count("LISTEN"):
            return p
        time.sleep(0.1)
    raise RuntimeError("http server did not start")


def stop(p):
    p.terminate()
    try:
        p.wait(3)
    except subprocess.TimeoutExpired:
        p.kill()


@unittest.skipUnless(ROOT, "needs root (network namespaces)")
class Interop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lab.topo_up()
        cls.blobdir = "/tmp/nwg-blob"
        os.makedirs(cls.blobdir, exist_ok=True)
        data = os.urandom(8 << 20)
        with open(f"{cls.blobdir}/blob", "wb") as f:
            f.write(data)
        cls.blob_sha = hashlib.sha256(data).hexdigest()

    @classmethod
    def tearDownClass(cls):
        lab.topo_down()

    def setUp(self):
        self.tunnels, self.procs = [], []

    def tearDown(self):
        for p in self.procs:
            stop(p)
        for t in self.tunnels:
            t.stop()

    def tunnel(self, *a, **kw):
        t = lab.Tunnel(*a, **kw)
        self.tunnels.append(t)
        return t

    # ---- interop ----

    def test_ping_matrix(self):
        """Every client/server pairing that includes nano-wg passes traffic both ways."""
        for c, s in [("nwg", "kernel"), ("kernel", "nwg"), ("nwg", "wggo"), ("wggo", "nwg"), ("nwg", "nwg")]:
            with self.subTest(client=c, server=s):
                t = lab.Tunnel(c, s)
                try:
                    self.assertEqual(lab.ping("c", "10.9.0.1", count=5), 5)
                    self.assertEqual(lab.ping("s", "10.9.0.2", count=5), 5)
                finally:
                    t.stop()

    def test_tcp_transfer_integrity(self):
        """8 MiB over HTTP through the tunnel arrives bit-identical (padding, counters, reordering)."""
        for c, s in [("nwg", "kernel"), ("kernel", "nwg"), ("nwg", "wggo")]:
            with self.subTest(client=c, server=s):
                t = lab.Tunnel(c, s)
                srv = http_server("s", "10.9.0.1", 8080, self.blobdir)
                try:
                    out = lab.nsx("c", "sh -c 'curl -sf --max-time 30 http://10.9.0.1:8080/blob | sha256sum'")
                    self.assertEqual(out.split()[0], self.blob_sha)
                finally:
                    stop(srv)
                    t.stop()

    def test_preshared_key(self):
        psk = lab.sh(f"{lab.BIN}/nwg genkey").strip()
        t = lab.Tunnel("nwg", "kernel", psk=psk)
        try:
            self.assertEqual(lab.ping("c", "10.9.0.1", count=3), 3)
        finally:
            t.stop()

    def test_preshared_key_mismatch_blocks_traffic(self):
        keys = lab.Keys()
        t = lab.Tunnel("kernel", "nwg", keys=keys, psk=lab.sh(f"{lab.BIN}/nwg genkey").strip())
        self.tunnels.append(t)
        # Reconfigure the kernel client with a different PSK.
        psk_file = os.path.join(t.dir, "other.psk")
        with open(psk_file, "w") as f:
            f.write(lab.sh(f"{lab.BIN}/nwg genkey"))
        lab.nsx("c", f"{lab.WG} set wgc peer {keys.s_pub} preshared-key {psk_file}")
        self.assertEqual(lab.ping("c", "10.9.0.1", count=2, timeout=4), 0)

    def test_nwg_initiates_as_server_side(self):
        """The side that usually answers can also initiate (rekey from either end)."""
        k = lab.Keys()
        d = lab.sh("mktemp -d").strip()
        lab.write_conf(f"{d}/c.conf", k.c_priv, k.s_pub, "10.9.0.0/24", port=51821)
        lab.write_conf(f"{d}/s.conf", k.s_priv, k.c_pub, "10.9.0.2/32", port=lab.PORT,
                       endpoint="192.168.1.2:51821")
        s = lab.Endpoint("s", "nwg", "wgs", f"{d}/s.conf", "10.9.0.1/24", d)
        c = lab.Endpoint("c", "kernel", "wgc", f"{d}/c.conf", "10.9.0.2/24", d)
        try:
            self.assertEqual(lab.ping("s", "10.9.0.2", count=3), 3)
        finally:
            c.stop()
            s.stop()

    # ---- protocol properties ----

    def test_replayed_packet_rejected_and_endpoint_kept(self):
        """A captured data packet re-sent from another address is dropped by the replay window
        and does not move the peer's endpoint (roaming only follows fresh authenticated packets)."""
        t = self.tunnel("nwg", "nwg")
        self.assertEqual(lab.ping("c", "10.9.0.1", count=2), 2)
        captured = {}

        def sniff():  # in r: grab one data packet (type 4) heading to the server
            # ETH_P_ALL (3): a packet socket for ETH_P_IP only never sees outgoing frames.
            code = ("import socket,sys\n"
                    "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))\n"
                    "s.bind(('rs',0)); s.settimeout(5)\n"
                    "while True:\n"
                    "  f,a=s.recvfrom(65535)\n"
                    "  ip=f[14:]; ihl=(ip[0]&15)*4\n"
                    "  if f[12:14]==bytes([8,0]) and ip[9]==17 and ip[ihl+2:ihl+4]==bytes([0xca,0x6c]) and ip[ihl+8]==4:\n"
                    "    sys.stdout.write(ip[ihl+8:].hex()); break\n")
            captured["hex"] = lab.nsx("r", f"python3 -c \"{code}\"")
        th = threading.Thread(target=sniff)
        th.start()
        time.sleep(0.5)
        lab.ping("c", "10.9.0.1", count=1)
        th.join()
        payload = captured["hex"]
        self.assertTrue(payload)
        time.sleep(1.2)
        before = t.server.read_stats()
        lab.nsx("f", f"python3 -c \"import socket;s=socket.socket(2,2);"
                     f"[s.sendto(bytes.fromhex('{payload}'),('192.168.9.2',{lab.PORT})) for _ in range(5)]\"")
        time.sleep(1.5)
        after = t.server.read_stats()
        self.assertEqual(after["rx_replay"] - before["rx_replay"], 5)
        self.assertEqual(after["rx_packets"], before["rx_packets"])
        self.assertTrue(after["endpoints"][0].startswith("192.168.1.2:"), after["endpoints"])

    def test_inner_source_outside_allowed_ips_dropped(self):
        """Cryptokey routing on receive: the server allows 10.9.0.2/32 for this peer only."""
        t = self.tunnel("kernel", "nwg")
        lab.nsx("c", "ip addr add 10.9.0.5/24 dev wgc")
        self.assertEqual(lab.ping("c", "10.9.0.1", count=2), 2)
        time.sleep(1.2)
        before = t.server.read_stats()
        self.assertEqual(lab.ping("c", "10.9.0.1 -I 10.9.0.5", count=3, timeout=4), 0)
        time.sleep(1.2)
        self.assertGreaterEqual(t.server.read_stats()["rx_bad_source"] - before["rx_bad_source"], 3)

    def test_roaming(self):
        """The client's source address changes; the server follows it without a new handshake."""
        for server in ["nwg", "kernel"]:
            with self.subTest(server=server):
                t = lab.Tunnel("nwg", server)
                try:
                    self.assertEqual(lab.ping("c", "10.9.0.1", count=2), 2)
                    lab.nsx("c", "ip route replace default via 192.168.2.1 dev cb")
                    lab.nsx("c", "ip link set ca down")
                    self.assertEqual(lab.ping("c", "10.9.0.1", count=3), 3)
                    self.assertEqual(lab.ping("s", "10.9.0.2", count=3), 3)
                    if server == "kernel":
                        ep = lab.nsx("s", f"{lab.WG} show wgs endpoints")
                    else:
                        time.sleep(1.2)
                        ep = json.dumps(t.server.read_stats()["endpoints"])
                    self.assertIn("192.168.2.2:", ep)
                finally:
                    t.stop()
                    lab.nsx("c", "ip link set ca up")
                    lab.nsx("c", "ip route replace default via 192.168.1.1 dev ca")

    def test_cookie_reply_interop_with_kernel_initiator(self):
        """nano-wg in 'always under load' mode answers the kernel's initiation with a cookie;
        the kernel retries with mac2 after REKEY_TIMEOUT and the handshake completes."""
        t = self.tunnel("kernel", "nwg", server_args="-cookies always")
        t0 = time.time()
        got = lab.ping("c", "10.9.0.1", count=1, timeout=15)
        took = time.time() - t0
        self.assertGreaterEqual(got, 1)
        self.assertGreater(took, 4.5)  # one REKEY_TIMEOUT
        time.sleep(1.2)
        st = t.server.read_stats()
        self.assertGreaterEqual(st["cookies_sent"], 1)
        self.assertEqual(st["handshakes"], 1)

    def test_cookie_reply_from_nwg_to_nwg(self):
        t = self.tunnel("nwg", "nwg", server_args="-cookies always")
        self.assertGreaterEqual(lab.ping("c", "10.9.0.1", count=1, timeout=15), 1)
        time.sleep(1.2)
        self.assertGreaterEqual(t.client.read_stats()["cookies_recv"], 1)

    def test_tunnel_mtu(self):
        """MTU 1420: the largest DF ping is 1392 bytes of payload (1420 - 20 IP - 8 ICMP)."""
        self.tunnel("nwg", "kernel")
        self.assertEqual(lab.ping("c", "10.9.0.1", count=2, size=1392, df=True), 2)
        self.assertEqual(lab.ping("c", "10.9.0.1", count=1, size=1393, df=True, timeout=2), 0)

    def test_batched_send_after_path_mtu_learned(self):
        """Regression: once ICMP frag-needed teaches the kernel a 1400 path MTU, a UDP GSO send of
        1480-byte segments fails with EMSGSIZE. The batched sender must fall back to single
        datagrams (which the kernel fragments) instead of dropping the whole run."""
        lab.topo_up(wan_mtu=1400)
        try:
            t = self.tunnel("nwg", "nwg", client_args="-pmtu want", server_args="-pmtu want")
            self.assertEqual(lab.ping("c", "10.9.0.1", count=2, size=1392, df=True), 2)  # learns PMTU
            self.assertIn("mtu 1400", lab.nsx("c", "ip route get 192.168.9.2"))
            # The client is the bulk sender (iperf3 c -> s), so its learned path MTU applies.
            srv = subprocess.Popen("exec ip netns exec s iperf3 -s -1 -B 10.9.0.1", shell=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.procs.append(srv)
            time.sleep(0.4)
            out = json.loads(lab.nsx("c", "iperf3 -c 10.9.0.1 -t 2 -J"))
            self.assertGreater(out["end"]["sum_received"]["bits_per_second"], 50e6)
            time.sleep(1.2)
            self.assertGreater(t.client.read_stats()["tx_errors"], 0)  # the fallback did run
        finally:
            for p in self.procs:
                stop(p)
            self.procs = []
            for x in self.tunnels:
                x.stop()
            self.tunnels = []
            lab.topo_up()

    # ---- SOCKS5 through the tunnel ----

    def socks_setup(self, iface_arg="-iface wgc"):
        os.makedirs("/etc/netns/c", exist_ok=True)
        with open("/etc/netns/c/hosts", "w") as f:
            f.write("127.0.0.1 localhost\n10.9.0.1 origin.test\n")
        p = subprocess.Popen(f"exec ip netns exec c {lab.BIN}/nsocks -listen 127.0.0.1:1080 -user alice "
                             f"-pass s3cret -q {iface_arg}", shell=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        time.sleep(0.3)

    def curl(self, url, creds="alice:s3cret", proxy="socks5h"):
        r = lab.nsx("c", f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 "
                         f"-x {proxy}://{creds}@127.0.0.1:1080 {url}", check=False)
        return r.strip()

    def test_socks5_curl_through_tunnel(self):
        self.tunnel("nwg", "kernel")
        self.procs.append(http_server("s", "10.9.0.1", 8080, self.blobdir))
        self.socks_setup()
        self.assertEqual(self.curl("http://origin.test:8080/blob"), "200")   # name resolved by the proxy
        self.assertEqual(self.curl("http://10.9.0.1:8080/blob", proxy="socks5"), "200")  # curl resolves
        self.assertEqual(self.curl("http://origin.test:8080/blob", creds="alice:wrong"), "000")
        sha = lab.nsx("c", "sh -c 'curl -s --max-time 30 -x socks5h://alice:s3cret@127.0.0.1:1080 "
                           "http://origin.test:8080/blob | sha256sum'").split()[0]
        self.assertEqual(sha, self.blob_sha)

    def test_socks5_fails_closed_when_tunnel_is_down(self):
        """With -iface, a destination also reachable outside the tunnel is not leaked to when the
        tunnel interface is gone; without it, the same request quietly goes out the underlay."""
        self.procs.append(http_server("s", "192.168.9.2", 8081, self.blobdir))  # underlay-reachable
        t = self.tunnel("nwg", "kernel")
        self.socks_setup()
        self.assertEqual(self.curl("http://192.168.9.2:8081/blob"), "000")  # bound to wgc: no route
        t.client.stop()
        self.assertEqual(self.curl("http://192.168.9.2:8081/blob"), "000")
        stop(self.procs.pop())
        self.socks_setup(iface_arg="")
        self.assertEqual(self.curl("http://192.168.9.2:8081/blob"), "200")  # the leak -iface prevents


if __name__ == "__main__":
    unittest.main()
