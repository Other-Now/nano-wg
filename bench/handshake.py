"""Handshake cost: CPU per message (Go benchmarks) and time to first packet on a fresh tunnel.

    sudo python3 bench/handshake.py [reps]
"""
import os
import re
import sys
import time
from common import lab, med, write, NAMES

reps = int(sys.argv[1]) if len(sys.argv) > 1 else 15

bench = lab.sh(f"cd {os.path.dirname(os.path.abspath(__file__))}/.. && go test -run x -bench . -benchtime 2s ./noise/")
cpu = {m.group(1): float(m.group(2)) / 1000 for m in
       re.finditer(r"Benchmark(\w+)-\d+\s+\d+\s+([\d.]+) ns/op", bench)}

lab.topo_up()
first, steady, inner = {}, {}, []
for r in range(reps):
    for impl in ["kernel", "wggo", "nwg"]:
        t = lab.Tunnel(impl, impl)
        t0 = time.perf_counter()
        ok = lab.ping("c", "10.9.0.1", count=1, timeout=10, interval=0.01)
        t1 = time.perf_counter()
        if ok:
            first.setdefault(impl, []).append((t1 - t0) * 1000)
        # steady-state: same command, session established
        t0 = time.perf_counter()
        lab.ping("c", "10.9.0.1", count=1, timeout=10)
        steady.setdefault(impl, []).append((time.perf_counter() - t0) * 1000)
        if impl == "nwg":
            time.sleep(1.1)
            us = t.client.read_stats().get("last_handshake_rtt_us")
            if us:
                inner.append(us / 1000)
        t.stop()
lab.topo_down()

lines = ["# Handshake cost", "",
         "## CPU per operation (Go benchmarks, `go test -bench . ./noise/`, one core)", "",
         "golang.org/x/crypto X25519 on an i5-9300H under WSL2 with another workload running; the ratios "
         "matter more than the absolute values.", "",
         "| operation | µs |", "|---|---|",
         f"| one X25519 scalar multiplication | {cpu.get('X25519', 0):.1f} |",
         f"| full handshake, both sides: 8 X25519 (3 DH per side + each ephemeral public key; static-static is precomputed) + hashing | {cpu.get('Handshake', 0):.1f} |",
         f"| responder: consume one initiation (1 DH; what a flood packet costs without cookies) | {cpu.get('ConsumeInitiation', 0):.1f} |",
         f"| responder: check mac1 + build a cookie reply (what it costs with cookies) | {cpu.get('CookieReply', 0):.2f} |",
         "",
         f"## Time to first packet on a fresh tunnel ({reps} fresh tunnels per implementation, median ms)", "",
         "`ping -c 1` wall time through a tunnel with no session yet (handshake + echo), and the same command "
         "once the session exists. Wall time includes starting ping in the namespace.", "",
         "| implementation (both ends) | first ping | steady ping | difference |", "|---|---|---|---|"]
for impl in ["kernel", "wggo", "nwg"]:
    f, s = med(first.get(impl, [])), med(steady.get(impl, []))
    lines.append(f"| {NAMES[impl]} | {f:.2f} | {s:.2f} | {f - s:.2f} |")
if inner:
    lines += ["", f"nano-wg's own measurement, initiation sent -> response processed: median **{med(inner):.2f} ms** "
              f"(min {min(inner):.2f}, max {max(inner):.2f})."]
write("handshake.md", "\n".join(lines) + "\n")
