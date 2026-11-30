"""Roaming: the client's outer address changes.

Move = the client's default route switches from ca (192.168.1.2) to cb (192.168.2.2) and ca
goes down. Inner tunnel addresses do not change. A WireGuard peer updates its endpoint to the
source of the latest authenticated packet, without a new handshake.

A. During a TCP transfer (move at t = 4 s): does the connection survive, what does it cost.
B. While idle, then the SERVER sends first: the server still has the old address and only
   learns the new one when the client sends something. Measured with and without
   PersistentKeepalive on the client.

    sudo python3 bench/roaming.py [reps]
"""
import sys
import threading
import time
from common import lab, iperf, med, write, NAMES

reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3
INTERVAL, ROAM_AT, SECS = 0.1, 4.0, 10


def move():
    lab.nsx("c", "ip route replace default via 192.168.2.1 dev cb")
    lab.nsx("c", "ip link set ca down")


def move_back():
    lab.nsx("c", "ip link set ca up")
    lab.nsx("c", "ip route replace default via 192.168.1.1 dev ca")


def first_reply_s(ns, dst, limit):
    t0 = time.time()
    ok = lab.ping(ns, dst, count=1, timeout=limit, interval=0.1)
    return time.time() - t0 if ok else None


lab.topo_up()
A, B = {}, {}
for r in range(reps):
    for impl in ["kernel", "wggo", "nwg"]:
        for reverse in [False, True]:
            t = lab.Tunnel(impl, impl)
            lab.ping("c", "10.9.0.1", count=1)
            th = threading.Thread(target=lambda: (time.sleep(ROAM_AT + 0.4), move()))
            th.start()
            g, series = iperf("c", "10.9.0.1", SECS, reverse=reverse, extra=f"-i {INTERVAL}")
            th.join()
            i0 = int(ROAM_AT / INTERVAL)
            before = med(series[10:i0 - 2]) if len(series) > i0 else 0
            after = med(series[i0 + 10:]) if len(series) > i0 + 10 else 0
            dip = min(series[i0 - 2:i0 + 10]) if len(series) > i0 + 10 else 0
            A.setdefault((impl, reverse), []).append((after > 0.01, before, dip, after, iperf.retransmits))
            t.stop()
            move_back()
        for ka in [None, 5]:
            t = lab.Tunnel(impl, impl, keepalive=ka)
            lab.ping("c", "10.9.0.1", count=1)
            time.sleep(0.5)
            move()
            B.setdefault((impl, ka), []).append(first_reply_s("s", "10.9.0.2", 20))
            t.stop()
            move_back()
    print(r, A, B, flush=True)
lab.topo_down()

lines = ["# Roaming", "",
         "The client's outer address changes from 192.168.1.2 to 192.168.2.2 (route moved to its second "
         "link, first link down). Same implementation on both ends; WSL2.", "",
         f"## A. During a TCP transfer ({reps} runs each)", "",
         f"iperf3 for {SECS} s with {INTERVAL} s intervals, move at t = {ROAM_AT} s. 'Server -> client' is "
         "iperf3 -R: the client then only sends ACKs.", "",
         "| implementation | direction | survived | Gbit/s before | worst 0.1 s interval around the move | Gbit/s after | TCP retransmits |",
         "|---|---|---|---|---|---|---|"]
for (impl, rev), v in A.items():
    lines.append(f"| {NAMES[impl]} | {'server -> client' if rev else 'client -> server'} | "
                 f"{sum(1 for x in v if x[0])}/{len(v)} | {med([x[1] for x in v]):.2f} | "
                 f"{med([x[2] for x in v]):.2f} | {med([x[3] for x in v]):.2f} | "
                 f"{med([x[4] for x in v if x[4] is not None]):.0f} |")
lines += ["", f"## B. Idle client moves, then the server sends first ({reps} runs each)", "",
          "Time from the server's first ping to the first reply, 20 s limit.", "",
          "| implementation | client PersistentKeepalive | replies within 20 s | time to first reply (s, median) |",
          "|---|---|---|---|"]
for (impl, ka), v in B.items():
    got = [x for x in v if x is not None]
    lines.append(f"| {NAMES[impl]} | {f'{ka} s' if ka else 'off'} | {len(got)}/{len(v)} | "
                 f"{med(got):.1f} |" if got else
                 f"| {NAMES[impl]} | {f'{ka} s' if ka else 'off'} | 0/{len(v)} | never |")
write("roaming.md", "\n".join(lines) + "\n")
