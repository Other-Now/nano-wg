"""MTU black hole: a 1400-byte link on the path and ICMP "fragmentation needed" filtered.

Tunnel MTU is 1420, so a full inner packet becomes a 1420 + 60 = 1480-byte outer datagram
(20 IP + 8 UDP + 16 header + 16 tag), which does not fit the 1400-byte r-s link.
  * outer DF clear: r fragments it, s reassembles. Works, slower.
  * outer DF set: r drops it and sends ICMP frag-needed. If that ICMP arrives, the sender's
    kernel learns the path MTU and (IP_PMTUDISC_WANT) fragments locally from then on. If a
    firewall drops it, nothing large ever arrives while small packets work: a black hole.

    sudo python3 bench/mtu.py [reps]
"""
import sys
from common import lab, iperf, med, write

reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3
CASES = {"kernel WireGuard": ("kernel", ""), "wireguard-go": ("wggo", ""),
         "nano-wg, DF clear (default, -pmtu dont)": ("nwg", "-pmtu dont"),
         "nano-wg, DF set (Linux UDP default, -pmtu want)": ("nwg", "-pmtu want"),
         "nano-wg, DF set, no EMSGSIZE fallback (first version)": ("nwg", "-pmtu want -no-emsgsize-fallback")}


def r_dest_unreach():
    rows = [l.split() for l in lab.nsx("r", "cat /proc/net/snmp").splitlines() if l.startswith("Icmp:")]
    return int(rows[1][rows[0].index("OutDestUnreachs")])


res = {}
for rep in range(reps):
    for label, (impl, args) in CASES.items():
        for icmp in ["delivered", "dropped"]:
            lab.topo_up(wan_mtu=1400)
            if icmp == "dropped":
                lab.nsx("r", "tc qdisc add dev ra clsact")
                lab.nsx("r", "tc filter add dev ra egress protocol ip pref 1 flower ip_proto icmp "
                             "type 3 code 4 action drop")
            t = lab.Tunnel(impl, impl, client_args=args, server_args=args)
            small = lab.ping("c", "10.9.0.1", count=3)
            u0 = r_dest_unreach()
            full = lab.ping("c", "10.9.0.1", count=3, size=1392, df=True, timeout=4)
            g, _ = iperf("c", "10.9.0.1", 3)
            res.setdefault((label, icmp), []).append((small, full, g, r_dest_unreach() - u0))
            t.stop()
            print(rep, label, icmp, res[(label, icmp)][-1], flush=True)
lab.topo_down()

lines = ["# MTU black hole", "",
         "r-s link MTU 1400, tunnel MTU 1420 (outer datagram 1480). 'Dropped' = a tc filter on r drops ICMP "
         f"type 3 code 4 towards the client. {reps} runs, medians. Same implementation on both ends.", "",
         "| implementation | frag-needed ICMP | small ping (3) | full-size 1392-byte ping, inner DF (3) | "
         "TCP Gbit/s | frag-needed sent by r |", "|---|---|---|---|---|---|"]
for (label, icmp), v in res.items():
    lines.append(f"| {label} | {icmp} | {med([x[0] for x in v]):.0f} | {med([x[1] for x in v]):.0f} | "
                 f"{med([x[2] for x in v]):.2f} | {med([x[3] for x in v]):.0f} |")
write("mtu.md", "\n".join(lines) + "\n")
