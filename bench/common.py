import json
import os
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests import lab  # noqa: E402

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
IMPLS = ["kernel", "wggo", "nwg"]
NAMES = {"kernel": "kernel WireGuard", "wggo": "wireguard-go", "nwg": "nano-wg", "plain": "no tunnel"}


def iperf(ns_client, dst, secs=5, reverse=False, extra=""):
    """TCP throughput in Gbit/s (receiver side), plus the per-interval series."""
    srv = subprocess.Popen(f"exec ip netns exec s iperf3 -s -1 -B {dst}", shell=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    try:
        out = lab.nsx(ns_client, f"iperf3 -c {dst} -t {secs} -J {'-R' if reverse else ''} {extra}", check=False)
    finally:
        try:
            srv.wait(5)
        except subprocess.TimeoutExpired:
            srv.kill()
    try:
        j = json.loads(out)
        gbps = j["end"]["sum_received"]["bits_per_second"] / 1e9
        series = [iv["sum"]["bits_per_second"] / 1e9 for iv in j["intervals"]]
        iperf.retransmits = j["end"]["sum_sent"].get("retransmits", 0)
        return gbps, series
    except (ValueError, KeyError):
        iperf.retransmits = None
        return 0.0, []


def cpu_seconds(pid):
    """utime + stime of a process and its threads, in seconds."""
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def med(xs):
    return statistics.median(xs) if xs else float("nan")


def write(name, text):
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, name), "w") as f:
        f.write(text)
    print(text)
