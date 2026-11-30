"""Rekey: a 150 s ping stream across REKEY_AFTER_TIME (120 s) against kernel WireGuard.

The initiator must start a new handshake after 120 s and both sides must switch keys
without losing packets (the old session keeps decrypting in flight packets as "previous").

    sudo python3 bench/rekey.py
"""
import time
from common import lab, write

SECS = 150
lab.topo_up()
rows = []
for c, s in [("nwg", "kernel"), ("kernel", "nwg")]:
    t = lab.Tunnel(c, s)
    out = lab.nsx("c", f"ping -n -q -i 0.5 -c {SECS * 2} 10.9.0.1", check=False)
    line = [l for l in out.splitlines() if "received" in l][0]
    time.sleep(1.2)
    nwg = t.client if c == "nwg" else t.server
    hs = nwg.read_stats().get("handshakes")
    rows.append(f"| nano-wg {'client (initiator)' if c == 'nwg' else 'server (responder)'} vs kernel | {line.strip()} | {hs} |")
    t.stop()
lab.topo_down()
write("rekey.md", "\n".join([
    "# Rekey across REKEY_AFTER_TIME", "",
    f"ping every 0.5 s for {SECS} s through a fresh tunnel; the initiator must rehandshake at 120 s.", "",
    "| pairing | ping result | handshakes completed by nano-wg |", "|---|---|---|"] + rows) + "\n")
