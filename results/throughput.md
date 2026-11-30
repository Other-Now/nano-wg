# TCP throughput through the tunnel

iperf3, one TCP stream c -> s through router r, 5 s per run, 5 reps interleaved across cases, Gbit/s at the receiver.
WSL2 with 4 vCPUs shared by both tunnel ends, the router, iperf3 and another workload: compare rows with each other, not with other machines.

| path | Gbit/s median | min-max | daemon CPU, both ends (cores) | TCP retransmits | client tunnel-device TX drops |
|---|---|---|---|---|---|
| no tunnel | **29.25** | 27.32-30.65 | - | - | - |
| kernel WireGuard (both ends) | **1.06** | 0.79-1.15 | - | 0 | 0 |
| wireguard-go (both ends) | **2.66** | 2.50-2.83 | 2.77 | 0 | 0 |
| nano-wg, one datagram per syscall | **0.77** | 0.50-0.81 | 2.11 | 25 | 25 |
| nano-wg, batched (UDP GSO/GRO) | **1.54** | 1.36-1.59 | 1.53 | 26 | 26 |
| nano-wg client -> kernel server | **1.58** | 1.55-1.61 | - | 55 | 55 |
| kernel client -> nano-wg server | **1.48** | 1.44-1.59 | - | 192 | 0 |

Packets per UDP syscall in the nano-wg runs (client sends / server receives, median):

- nano-wg, one datagram per syscall: 1.0 / 1.0
- nano-wg, batched (UDP GSO/GRO): 31.1 / 103.6
