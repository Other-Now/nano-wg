# Handshake flood

hsflood sends initiations with a valid mac1 and unknown static keys for 25 s from its own namespace and ignores cookie replies. A new nano-wg client starts its first handshake 3 s in. 5 runs per responder, medians. WSL2, 4 vCPUs shared by flooder, router and responder.

| responder | legit client through after (s) | got through | flood rate (initiations/s) | socket-buffer drops/s | responder DH/s | cookie replies/s | handshake-queue drops/s | responder CPU (cores) | VM CPU busy (of 4) |
|---|---|---|---|---|---|---|---|---|---|
| nano-wg default: checks before 2 queues, recvmmsg | 12.8 | 4/5 | 248,915 | 3,322 | 5 | 95,540 | 150,047 | 1.72 | 3.49 |
| nano-wg: checks before 2 queues, one recvfrom per datagram | 6.6 | 4/5 | 271,186 | 93,662 | 5 | 88,337 | 86,675 | 1.67 | 3.52 |
| nano-wg first design: checks after 1 queue | 18.2 | 3/5 | 272,178 | 0 | 0 | 86,185 | 185,993 | 1.57 | 3.41 |
| nano-wg, cookies off | - | 0/5 | 248,110 | 65,891 | 10,337 | 0 | 169,986 | 2.14 | 3.90 |
| kernel WireGuard | 5.1 | 5/5 | 97,287 | 0 | - | - | - | - | 2.72 |
| wireguard-go | 15.3 | 5/5 | 238,018 | 80 | - | - | - | 1.78 | 3.47 |
