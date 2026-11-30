"""TCP throughput through the tunnel, interleaved reps.

    sudo python3 bench/throughput.py [reps] [seconds]
"""
import json
import sys
from common import lab, iperf, med, write, cpu_seconds


def tun_tx_dropped(ns, dev):
    j = json.loads(lab.nsx(ns, f"ip -s -j link show dev {dev}"))
    return j[0]["stats64"]["tx"]["dropped"]

reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3
secs = int(sys.argv[2]) if len(sys.argv) > 2 else 5

# label -> (client impl, server impl, client args, server args)
CASES = {
    "kernel WireGuard (both ends)": ("kernel", "kernel", "", ""),
    "wireguard-go (both ends)": ("wggo", "wggo", "", ""),
    "nano-wg, one datagram per syscall": ("nwg", "nwg", "-batch=false", "-batch=false"),
    "nano-wg, batched (UDP GSO/GRO)": ("nwg", "nwg", "", ""),
    "nano-wg client -> kernel server": ("nwg", "kernel", "", ""),
    "kernel client -> nano-wg server": ("kernel", "nwg", "", ""),
}

lab.topo_up()
res = {"no tunnel": []}
res.update({k: [] for k in CASES})
cpu, ratio, drops, retr = {}, {}, {}, {}
for r in range(reps):
    res["no tunnel"].append(iperf("c", "192.168.9.2", secs)[0])
    for label, (ci, si, ca, sa) in CASES.items():
        t = lab.Tunnel(ci, si, client_args=ca, server_args=sa)
        lab.ping("c", "10.9.0.1", count=1)
        eps = [e for e in (t.client, t.server) if e.pid()]
        c0 = [cpu_seconds(e.pid()) for e in eps]
        g, _ = iperf("c", "10.9.0.1", secs)
        if ci == si and eps:
            cpu.setdefault(label, []).append(sum(cpu_seconds(e.pid()) - c for e, c in zip(eps, c0)) / secs)
        res[label].append(g)
        retr.setdefault(label, []).append(iperf.retransmits or 0)
        drops.setdefault(label, []).append(tun_tx_dropped("c", "wgc"))
        t.stop()
        if ci == si == "nwg":
            cs, ss = t.client.read_stats(), t.server.read_stats()
            ratio.setdefault(label, []).append((cs["tx_packets"] / max(1, cs["tx_syscalls"]),
                                                ss["rx_packets"] / max(1, ss["rx_syscalls"])))
    print(r, {k: round(v[-1], 2) for k, v in res.items()}, flush=True)
lab.topo_down()

lines = ["# TCP throughput through the tunnel", "",
         f"iperf3, one TCP stream c -> s through router r, {secs} s per run, {reps} reps interleaved across "
         "cases, Gbit/s at the receiver.",
         "WSL2 with 4 vCPUs shared by both tunnel ends, the router, iperf3 and another workload: compare "
         "rows with each other, not with other machines.", "",
         "| path | Gbit/s median | min-max | daemon CPU, both ends (cores) | TCP retransmits | client tunnel-device TX drops |",
         "|---|---|---|---|---|---|"]
for k, v in res.items():
    c = f"{med(cpu[k]):.2f}" if k in cpu else "-"
    rt = f"{med(retr[k]):.0f}" if k in retr else "-"
    dr = f"{med(drops[k]):.0f}" if k in drops else "-"
    lines.append(f"| {k} | **{med(v):.2f}** | {min(v):.2f}-{max(v):.2f} | {c} | {rt} | {dr} |")
lines += ["", "Packets per UDP syscall in the nano-wg runs (client sends / server receives, median):", ""]
for k, v in ratio.items():
    lines.append(f"- {k}: {med([a for a, _ in v]):.1f} / {med([b for _, b in v]):.1f}")
write("throughput.md", "\n".join(lines) + "\n")
