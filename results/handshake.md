# Handshake cost

## CPU per operation (Go benchmarks, `go test -bench . ./noise/`, one core)

golang.org/x/crypto X25519 on an i5-9300H under WSL2 with another workload running; the ratios matter more than the absolute values.

| operation | µs |
|---|---|
| one X25519 scalar multiplication | 111.1 |
| full handshake, both sides: 8 X25519 (3 DH per side + each ephemeral public key; static-static is precomputed) + hashing | 957.8 |
| responder: consume one initiation (1 DH; what a flood packet costs without cookies) | 121.3 |
| responder: check mac1 + build a cookie reply (what it costs with cookies) | 1.22 |

## Time to first packet on a fresh tunnel (15 fresh tunnels per implementation, median ms)

`ping -c 1` wall time through a tunnel with no session yet (handshake + echo), and the same command once the session exists. Wall time includes starting ping in the namespace.

| implementation (both ends) | first ping | steady ping | difference |
|---|---|---|---|
| kernel WireGuard | 5.49 | 4.88 | 0.61 |
| wireguard-go | 6.67 | 5.50 | 1.18 |
| nano-wg | 6.35 | 4.79 | 1.56 |

nano-wg's own measurement, initiation sent -> response processed: median **1.17 ms** (min 1.07, max 1.31).
