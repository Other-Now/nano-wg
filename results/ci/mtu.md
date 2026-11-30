# MTU black hole

r-s link MTU 1400, tunnel MTU 1420 (outer datagram 1480). 'Dropped' = a tc filter on r drops ICMP type 3 code 4 towards the client. 1 runs, medians. Same implementation on both ends.

| implementation | frag-needed ICMP | small ping (3) | full-size 1392-byte ping, inner DF (3) | TCP Gbit/s | frag-needed sent by r |
|---|---|---|---|---|---|
| kernel WireGuard | delivered | 3 | 3 | 1.41 | 0 |
| kernel WireGuard | dropped | 3 | 3 | 1.39 | 0 |
| wireguard-go | delivered | 3 | 3 | 0.01 | 1 |
| wireguard-go | dropped | 3 | 0 | 0.00 | 47 |
| nano-wg, DF clear (default, -pmtu dont) | delivered | 3 | 3 | 1.49 | 0 |
| nano-wg, DF clear (default, -pmtu dont) | dropped | 3 | 3 | 1.49 | 0 |
| nano-wg, DF set (Linux UDP default, -pmtu want) | delivered | 3 | 3 | 0.93 | 1 |
| nano-wg, DF set (Linux UDP default, -pmtu want) | dropped | 3 | 0 | 1.41 | 38 |
| nano-wg, DF set, no EMSGSIZE fallback (first version) | delivered | 3 | 3 | 0.00 | 1 |
| nano-wg, DF set, no EMSGSIZE fallback (first version) | dropped | 3 | 0 | 1.43 | 38 |
