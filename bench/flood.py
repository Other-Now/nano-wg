"""Handshake flood: what it costs the responder, and whether a real client still gets in.

hsflood (in namespace f) sends initiations with a valid mac1 and unknown static keys, as fast
as two goroutines can, and ignores cookie replies (as a spoofing attacker would). After 3 s of
flood a new legitimate client (nano-wg) starts its first handshake and pings: we time how long
until it gets through, and count what the responder did during the flood.

    sudo python3 bench/flood.py [reps]
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from common import lab, med, write, cpu_seconds

reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3
FLOOD_S = 25
SERVERS = {"nano-wg default: checks before 2 queues, recvmmsg": ("nwg", ""),
           "nano-wg: checks before 2 queues, one recvfrom per datagram": ("nwg", "-batch=false"),
           "nano-wg first design: checks after 1 queue": ("nwg", "-macs-in-workers"),
           "nano-wg, cookies off": ("nwg", "-cookies off"),
           "kernel WireGuard": ("kernel", ""), "wireguard-go": ("wggo", "")}


def rcvbuf_errors():
    rows = [l.split() for l in lab.nsx("s", "cat /proc/net/snmp").splitlines() if l.startswith("Udp:")]
    return int(rows[1][rows[0].index("RcvbufErrors")])


def proc_stat_busy():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    return sum(v) - v[3] - v[4], sum(v)  # busy, total (minus idle, iowait)


RAW = os.path.join(os.path.dirname(__file__), "..", "results", "flood_raw.json")
rows = {}
if "--append" in sys.argv and os.path.exists(RAW):
    rows = json.load(open(RAW))
reps = int([a for a in sys.argv[1:] if not a.startswith("--")][0]) if len(sys.argv) > 1 and sys.argv[1] != "--append" else reps
lab.topo_up()
for r in range(reps):
    for label, (impl, args) in SERVERS.items():
        k = lab.Keys()
        d = tempfile.mkdtemp(prefix="nwg-flood-")
        lab.write_conf(f"{d}/s.conf", k.s_priv, k.c_pub, "10.9.0.2/32", port=lab.PORT)
        lab.write_conf(f"{d}/c.conf", k.c_priv, k.s_pub, "10.9.0.0/24", endpoint=f"{lab.SERVER_UNDERLAY}:{lab.PORT}")
        srv = lab.Endpoint("s", impl, "wgs", f"{d}/s.conf", "10.9.0.1/24", d, args)
        b0, t0 = proc_stat_busy()
        rb0 = rcvbuf_errors()
        c0 = cpu_seconds(srv.pid()) if srv.pid() else None
        fl = subprocess.Popen(f"exec ip netns exec f {lab.BIN}/hsflood -target {lab.SERVER_UNDERLAY}:{lab.PORT} "
                              f"-pub {k.s_pub} -d {FLOOD_S}s -senders 2", shell=True,
                              stdout=subprocess.PIPE, text=True)
        time.sleep(3)
        cli = lab.Endpoint("c", "nwg", "wgc", f"{d}/c.conf", "10.9.0.2/24", d)
        ts = time.time()
        ok = lab.ping("c", "10.9.0.1", count=1, timeout=FLOOD_S - 4, interval=0.2)
        took = time.time() - ts if ok else None
        out = fl.communicate()[0]
        b1, t1 = proc_stat_busy()
        rb1 = rcvbuf_errors()
        cpu = (cpu_seconds(srv.pid()) - c0) / FLOOD_S if c0 is not None else None
        time.sleep(1.2)
        st = srv.read_stats()
        sent = int(out.split()[1]) if out.startswith("sent") else 0
        rows.setdefault(label, []).append(dict(
            took=took, flood_rate=sent / FLOOD_S, cpu=cpu, vm_busy=4 * (b1 - b0) / max(1, t1 - t0),
            dh=st.get("hs_consumed", 0) / FLOOD_S, cookies=st.get("cookies_sent", 0) / FLOOD_S,
            qdrop=st.get("hs_queue_drop", 0) / FLOOD_S, sockdrop=(rb1 - rb0) / FLOOD_S))
        cli.stop()
        srv.stop()
        print(r, label, rows[label][-1], flush=True)
lab.topo_down()
os.makedirs(os.path.dirname(RAW), exist_ok=True)
json.dump(rows, open(RAW, "w"), indent=1)


def f(v, fmt):
    v = [x for x in v if x is not None]
    return format(med(v), fmt) if v else "-"


lines = ["# Handshake flood", "",
         f"hsflood sends initiations with a valid mac1 and unknown static keys for {FLOOD_S} s from its own "
         "namespace and ignores cookie replies. A new nano-wg client starts its first handshake 3 s in. "
         f"{len(next(iter(rows.values())))} runs per responder, medians. WSL2, 4 vCPUs shared by flooder, router and responder.", "",
         "| responder | legit client through after (s) | got through | flood rate (initiations/s) | "
         "socket-buffer drops/s | responder DH/s | cookie replies/s | handshake-queue drops/s | responder CPU (cores) | VM CPU busy (of 4) |",
         "|---|---|---|---|---|---|---|---|---|---|"]
for label, v in rows.items():
    ok = sum(1 for x in v if x["took"] is not None)
    nwg = label.startswith("nano")
    lines.append(f"| {label} | {f([x['took'] for x in v], '.1f')} | {ok}/{len(v)} | "
                 f"{f([x['flood_rate'] for x in v], ',.0f')} | {f([x.get('sockdrop') for x in v], ',.0f')} | "
                 f"{f([x['dh'] for x in v], ',.0f') if nwg else '-'} | {f([x['cookies'] for x in v], ',.0f') if nwg else '-'} | "
                 f"{f([x['qdrop'] for x in v], ',.0f') if nwg else '-'} | {f([x['cpu'] for x in v], '.2f')} | "
                 f"{f([x['vm_busy'] for x in v], '.2f')} |")
write("flood.md", "\n".join(lines) + "\n")
