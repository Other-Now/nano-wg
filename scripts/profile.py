# CPU profile of both nano-wg ends during one iperf3 run.
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bench"))
from common import lab, iperf
lab.topo_up()
t = lab.Tunnel("nwg", "nwg", client_args="-cpuprofile /tmp/nwg-c.prof", server_args="-cpuprofile /tmp/nwg-s.prof")
lab.ping("c", "10.9.0.1", count=1)
print(iperf("c", "10.9.0.1", 8)[0])
t.stop(); lab.topo_down()
