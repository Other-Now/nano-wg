# TCP throughput through the tunnel

iperf3, one TCP stream c -> s through router r, 3 s per run, 1 reps interleaved across cases, Gbit/s at the receiver.
WSL2 with 4 vCPUs shared by both tunnel ends, the router, iperf3 and another workload: compare rows with each other, not with other machines.

| path | Gbit/s median | min-max | daemon CPU, both ends (cores) | TCP retransmits | client tunnel-device TX drops |
|---|---|---|---|---|---|
| no tunnel | **41.95** | 41.95-41.95 | - | - | - |
| kernel WireGuard (both ends) | **2.06** | 2.06-2.06 | - | 0 | 0 |
| wireguard-go (both ends) | **4.84** | 4.84-4.84 | 3.31 | 0 | 0 |
| nano-wg, one datagram per syscall | **1.17** | 1.17-1.17 | 2.34 | 36 | 36 |
| nano-wg, batched (UDP GSO/GRO) | **1.89** | 1.89-1.89 | 1.53 | 31 | 31 |
| nano-wg client -> kernel server | **2.70** | 2.70-2.70 | - | 76 | 76 |
| kernel client -> nano-wg server | **1.89** | 1.89-1.89 | - | 135 | 0 |

Packets per UDP syscall in the nano-wg runs (client sends / server receives, median):

- nano-wg, one datagram per syscall: 1.0 / 1.0
- nano-wg, batched (UDP GSO/GRO): 31.2 / 88.3
