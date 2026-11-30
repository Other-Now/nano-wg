# Roaming

The client's outer address changes from 192.168.1.2 to 192.168.2.2 (route moved to its second link, first link down). Same implementation on both ends; WSL2.

## A. During a TCP transfer (3 runs each)

iperf3 for 10 s with 0.1 s intervals, move at t = 4.0 s. 'Server -> client' is iperf3 -R: the client then only sends ACKs.

| implementation | direction | survived | Gbit/s before | worst 0.1 s interval around the move | Gbit/s after | TCP retransmits |
|---|---|---|---|---|---|---|
| kernel WireGuard | client -> server | 3/3 | 1.01 | 0.91 | 0.98 | 0 |
| kernel WireGuard | server -> client | 3/3 | 1.07 | 0.91 | 1.10 | 0 |
| wireguard-go | client -> server | 3/3 | 2.86 | 2.43 | 3.03 | 0 |
| wireguard-go | server -> client | 3/3 | 2.76 | 1.98 | 2.93 | 0 |
| nano-wg | client -> server | 3/3 | 1.47 | 1.13 | 1.47 | 61 |
| nano-wg | server -> client | 3/3 | 1.48 | 1.26 | 1.42 | 69 |

## B. Idle client moves, then the server sends first (3 runs each)

Time from the server's first ping to the first reply, 20 s limit.

| implementation | client PersistentKeepalive | replies within 20 s | time to first reply (s, median) |
|---|---|---|---|
| kernel WireGuard | off | 3/3 | 9.7 |
| kernel WireGuard | 5 s | 3/3 | 4.7 |
| wireguard-go | off | 3/3 | 9.6 |
| wireguard-go | 5 s | 3/3 | 4.5 |
| nano-wg | off | 3/3 | 9.6 |
| nano-wg | 5 s | 3/3 | 4.6 |
