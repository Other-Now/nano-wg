# nano-wg

[![ci](https://github.com/Other-Now/nano-wg/actions/workflows/ci.yml/badge.svg)](https://github.com/Other-Now/nano-wg/actions/workflows/ci.yml)

A WireGuard-compatible VPN in user space, written in Go from the whitepaper, plus a SOCKS5 server that sends
its connections through the tunnel. It interoperates with **kernel WireGuard** and **wireguard-go** in both
directions, and every benchmark runs all three on the same network-namespace lab.

| | |
|---|---|
| [noise/noise.go](noise/noise.go) | the handshake: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, message formats, TAI64N timestamps, transport-key split |
| [noise/cookie.go](noise/cookie.go) | mac1 / mac2, cookie replies (XChaCha20-Poly1305), the 2-minute rotating cookie secret |
| [replay/replay.go](replay/replay.go) | receive counter window (RFC 6479 style ring of 64-bit blocks, 1984 counters) |
| [device/device.go](device/device.go) | data plane: TUN ↔ UDP, cryptokey routing, index table, handshake queues and "under load" |
| [device/peer.go](device/peer.go) | per-peer sessions (current / previous / next), staging, the whitepaper timers (rekey, retry, keepalives) |
| [device/batch_linux.go](device/batch_linux.go) | batched data path: drain the TUN queue, UDP GSO (`UDP_SEGMENT`) sends, `recvmmsg` + `UDP_GRO` receives |
| [tun/tun_linux.go](tun/tun_linux.go), [config/config.go](config/config.go) | TUN device (`TUNSETIFF`), wg(8) config format (the same file feeds `wg setconf`) |
| [socks5/socks5.go](socks5/socks5.go) | SOCKS5 (RFC 1928) CONNECT with username/password (RFC 1929); `-iface` binds egress to the tunnel (fails closed) |
| [cmd/hsflood](cmd/hsflood/main.go) | handshake flooder used to measure the cookie mechanism |

About 2,600 lines of Go. Not implemented: IPv6 outer transport, runtime reconfiguration (UAPI / `wg set`),
the per-IP rate limit for cookie-validated initiations, TUN offload (`IFF_VNET_HDR`), multi-queue.

## Tests

- **Unit** (`go test ./...`): both handshake sides derive paired keys (with and without PSK), PSK mismatch
  and bit flips are rejected, cookie round trip and its binding to source address and mac1, replay window
  against a reference model over 200k random counters, SOCKS5 (auth, wrong password, no acceptable method,
  BIND refused, connection refused, half-close).
- **Interop, as root in network namespaces** (`tests/test_interop.py`, 14 tests, also in CI):
  - ping both ways for nano-wg ↔ kernel, kernel ↔ nano-wg, nano-wg ↔ wireguard-go, wireguard-go ↔ nano-wg, nano-wg ↔ nano-wg
  - an 8 MiB HTTP download arrives bit-identical (vs kernel and wireguard-go)
  - preshared key interop, and a PSK mismatch blocks traffic
  - nano-wg initiating from the "server" side
  - a captured data packet replayed from an attacker's address is dropped and does **not** move the peer's endpoint
  - an inner source address outside the peer's allowed IPs is dropped
  - roaming (endpoint follows the client's new address, vs nano-wg and kernel servers)
  - nano-wg's cookie reply is accepted by the kernel's initiator, which retries with mac2
  - tunnel MTU, the EMSGSIZE regression below, and SOCKS5 through the tunnel with curl (including fail-closed when the tunnel is down)
- **Rekey** ([results/rekey.md](results/rekey.md)): 150 s of pings across REKEY_AFTER_TIME, nano-wg as
  initiator and as responder against the kernel: 300/300 replies, 2 handshakes each.

## Results

All numbers are from one WSL2 VM (kernel 6.18, 4 vCPUs of an i5-9300H laptop) that also ran another
workload; both tunnel ends, the router, the load generator and the daemons share those 4 vCPUs. Compare
rows with each other, not with other machines. Lab: client c — router r — server s, plus a flooder f on r.

### Throughput — [results/throughput.md](results/throughput.md)

iperf3, one TCP stream c → s, 5 s, 5 interleaved reps, median Gbit/s.

| path | Gbit/s | daemon CPU (both ends) |
|---|---|---|
| no tunnel | 29.3 | |
| wireguard-go | **2.66** | 2.77 cores |
| nano-wg, batched (default) | **1.54** | 1.53 cores |
| kernel WireGuard | 1.06 | (in kernel) |
| nano-wg, one datagram per syscall | 0.77 | 2.11 cores |

A CPU profile of the unbatched version ([results/profile.md](results/profile.md)) showed ~80% of both ends in
syscalls and 7% in ChaCha20-Poly1305. Batching sends 31 datagrams per `sendmsg` (UDP GSO) and receives 104 per
`recvmmsg` (with GRO): **2.0× the throughput on 27% less CPU**. wireguard-go is still 1.7× faster: it also uses
TUN offload (`IFF_VNET_HDR`), so it reads and writes 64 KB TCP segments instead of 1420-byte packets.
Kernel WireGuard at 1.06 on this VM is surprising; I did not profile it.

**TUN drops are TCP's loss.** nano-wg runs show ~25 TCP retransmits per run, and they equal the client
tunnel interface's TX drop counter exactly (`ip -s link`): when the reader falls behind, the TUN queue
overflows, and TCP sees loss. Kernel WireGuard and wireguard-go show 0 of both.

**Second machine: the GitHub Actions runner** (Ubuntu 24.04, kernel 6.8, 1 rep, run 46408155858,
[results/ci/](results/ci/)): wireguard-go 4.84, kernel WireGuard 2.06, nano-wg batched 1.89, unbatched 1.17
Gbit/s (batching 1.6× there). Kernel WireGuard beats nano-wg on that machine, so its WSL figure looks like a
quirk of that VM. TUN TX drops again equal TCP retransmits (31 = 31), and the MTU table below reproduces row
for row.

### Handshake — [results/handshake.md](results/handshake.md)

| | |
|---|---|
| one X25519 (x/crypto, this VM) | 111 µs |
| full handshake, both sides (8 X25519 + hashing) | 958 µs |
| responder cost per flood packet without cookies (1 DH) | 121 µs |
| responder cost per flood packet with cookies (mac1 + cookie reply) | **1.2 µs** |
| initiation sent → response processed, over the lab (nano-wg ↔ nano-wg) | 1.17 ms |
| extra wall time of the first ping on a fresh tunnel: kernel / wireguard-go / nano-wg | 0.6 / 1.2 / 1.6 ms |

### Handshake flood — [results/flood.md](results/flood.md)

hsflood sends ~250k initiations/s with valid mac1 and unknown keys and ignores cookie replies; 3 s in, a new
legitimate client starts its first handshake. 5 runs each, 21 s limit.

| responder | legit client got in | median time | responder DH/s | responder CPU |
|---|---|---|---|---|
| nano-wg, cookies off | **0/5** | — | 10,337 | 2.14 cores |
| nano-wg, cookies on (default) | 4/5 | 12.8 s | **5** | 1.72 |
| wireguard-go | 5/5 | 15.3 s | | 1.78 |
| kernel WireGuard | 5/5 | 5.1 s | | — |

Without cookies the responder spends ~2 cores on Diffie-Hellman and the real client never gets in. With
cookies the DH work drops to ~5/s; the client still has to win a slot to get its first cookie, so it takes
1–3 retries (5 s each). The kernel's flooder only reached ~97k/s (kernel receive processing competes for the
same 4 vCPUs), so the kernel row is not at the same load.

### Roaming — [results/roaming.md](results/roaming.md)

- The client's outer address changes in the middle of an iperf3 transfer: the connection survives in 3/3 runs
  for all three implementations, both directions, with no handshake.
- The client moves **while idle** and then the server sends first: the server still has the old address and
  only learns the new one when the client next sends. That takes ~9.6 s for all three (the passive keepalive
  at 10 s), and ~4.6 s with `PersistentKeepalive = 5`.

### MTU black hole — [results/mtu.md](results/mtu.md)

1400-byte link between r and s, tunnel MTU 1420 (outer datagram 1480), ICMP frag-needed delivered or dropped:

| | ICMP delivered: full-size ping / TCP | ICMP dropped: full-size ping / TCP |
|---|---|---|
| kernel WireGuard (outer DF clear) | ok / 0.73 | ok / 0.73 |
| nano-wg default, outer DF clear (`-pmtu dont`) | ok / 0.87 | ok / 0.88 |
| nano-wg, DF set (`-pmtu want`, the Linux UDP default) | ok / 0.67 | **black hole** / 0.77 (by accident, below) |
| nano-wg DF set, before the EMSGSIZE fix | ok / **0.00** | black hole / 0.81 |
| wireguard-go | ok / **0.00** | black hole / 0.00 |

## Bugs the measurements found

1. **GSO + a learned path MTU = dead TCP.** With DF set and ICMP delivered, the kernel caches path MTU 1400
   for the server. A UDP GSO send of 1480-byte segments is then rejected with `EMSGSIZE` (GSO packets are
   never fragmented), so every batched send failed and TCP stopped at 0 while a ping of the same size worked.
   Fix: on `EMSGSIZE`, send that run one datagram at a time (the kernel fragments those). wireguard-go shows
   the same symptom; its GSO fallback (`conn/errors_linux.go`) only triggers on `EIO`, which fits the same
   cause, but I have not traced it.
2. **GSO quietly clears DF.** In the "ICMP dropped" case TCP kept working with DF requested. A capture on r
   ([results/df_bits.md](results/df_bits.md)): 1,728 large outer packets left with DF clear and only 4 with DF
   set. The kernel sets DF only if the whole skb fits the MTU, and a 60 KB GSO super-packet never does. Single
   datagrams (the ping) did carry DF and were black-holed. nano-wg's default (`IP_PMTUDISC_DONT`) clears DF
   on every packet, like kernel WireGuard (for which r sent no frag-needed at all), so both paths behave the
   same; `-pmtu want` exists to reproduce the other behaviour.
3. **A flood could push out the real client's retry.** A verbose trace under the flood: the client got its
   cookie, but both retries carrying a valid mac2 were dropped because the single handshake queue was full of
   flood packets; mac2 was only checked after queueing. Two redesigns followed, each measured: checking macs
   and building cookie replies inline made the receive goroutine the bottleneck (~40k replies/s in a one-off
   run, the rest dropped at the socket);
   the current one checks mac1/mac2 inline (two keyed BLAKE2s) and uses separate queues for DH-worthy messages
   and cookie replies, with `recvmmsg` on the socket. Across 5 runs the success rates (4/5 vs 3/5 for the
   first design) are within noise, so I don't claim the redesign as a measured win; the mechanism it removes
   was observed directly.
4. **TUN queue drops = TCP retransmits**, exactly equal (see Throughput).

Test-harness lessons: a packet socket opened for `ETH_P_IP` never sees outgoing frames (only `ETH_P_ALL`
does), and `Popen(..., shell=True)` without `exec` sends SIGTERM to `sh`, not to the daemon.

## Running it

```
go test ./...                                     # unit tests, no root
go build -o bin/ ./cmd/...
sudo NWG_BIN=$PWD/bin WGGO=/path/to/wireguard-go python3 -m unittest -v tests.test_interop
cd bench && sudo NWG_BIN=$PWD/../bin python3 throughput.py 5 5   # also handshake, flood, roaming, mtu, rekey
```

By hand (needs `ip` and a wg(8)-format config):

```
nwg genkey | tee c.key | nwg pubkey
sudo nwg up -i wg0 -c client.conf &         # [Interface] PrivateKey; [Peer] PublicKey, Endpoint, AllowedIPs
sudo ip addr add 10.9.0.2/24 dev wg0 && sudo ip link set wg0 mtu 1420 up
nsocks -listen 127.0.0.1:1080 -user alice -pass secret -iface wg0
curl -x socks5h://alice:secret@127.0.0.1:1080 http://10.9.0.1:8080/
```

## Limits

- IPv4 outer transport only (inner IPv4 and IPv6 are routed). One device, a handful of peers (allowed-IPs
  lookup is a linear scan).
- No UAPI: configuration is read once at start. No per-IP rate limit for cookie-validated initiations, so an
  attacker that can receive cookies at its real address can still make the responder do DH work.
- SOCKS5 does CONNECT only; names are resolved by the system resolver outside the tunnel (a DNS leak unless
  the resolver itself is reached through the tunnel).
- Everything was measured on one shared WSL2 VM; nothing here is from real links or separate machines.
