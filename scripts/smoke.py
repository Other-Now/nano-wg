# Quick manual check: each client/server implementation pair, a few pings.
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests import lab
lab.topo_up()
pairs = [p.split(":") for p in (sys.argv[1:] or ["nwg:kernel", "kernel:nwg", "nwg:nwg", "nwg:wggo", "wggo:nwg"])]
for c, s in pairs:
    t = lab.Tunnel(c, s)
    ok = lab.ping("c", "10.9.0.1", count=3)
    back = lab.ping("s", "10.9.0.2", count=3)
    print(f"client={c:6} server={s:6} c->s {ok}/3  s->c {back}/3", flush=True)
    if ok == 0:
        print(open(t.client.log).read()[-2000:], open(t.server.log).read()[-2000:])
    t.stop()
lab.topo_down()
