# CPU profile before batching (one-off)

`scripts/profile.py`: both ends nano-wg with `-batch=false`, one 8 s iperf3 run (0.72 Gbit/s),
`go tool pprof -top`.

| | client (sender) | server (receiver) |
|---|---|---|
| in syscalls (`Syscall6`) | 82.7% | 78.8% |
| ChaCha20-Poly1305 | 6.5% (seal) | 8.0% (open) |
| largest syscall | `sendto` 54% of samples | TUN `write` 45% |

Each `sendto` carries one 1452-byte datagram through veth, the router's forwarding and the
receiver's UDP socket; on veth much of that work runs in the sender's syscall. This is what
the UDP GSO/GRO batching in `device/batch_linux.go` reduces (see throughput.md).
