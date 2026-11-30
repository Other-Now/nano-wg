# Study notes

About a day for the code, half a day for the numbers and the hard questions.

| # | File | Be able to explain |
|---|---|---|
| 1 | `noise/noise.go` | the two handshake messages line by line: what each DH proves, what chain key / hash are, where the PSK enters |
| 2 | `noise/cookie.go` | mac1 vs mac2, why the cookie is bound to IP:port, why the reply is encrypted with mac1 as AD |
| 3 | `replay/replay.go` | why a window and not "counter > last", why the check runs after decryption |
| 4 | `device/peer.go` | current / previous / next sessions, staging, the timers (`tick`) |
| 5 | `device/device.go` | cryptokey routing both ways, the index table, `classify` and the two queues, roaming |
| 6 | `device/batch_linux.go` | UDP GSO runs, GRO split, the EMSGSIZE fallback |
| 7 | `socks5/socks5.go` | the 3 exchanges, reply codes, half-close, SO_BINDTODEVICE fail-closed |

## The handshake (say it without notes)

Keys: each side has a static key pair; the initiator already knows the responder's static public key.

**Message 1, initiation (148 bytes):** sender index, ephemeral public `e`, encrypted static, encrypted timestamp, mac1, mac2.
1. `C = HASH(construction)`, `H = HASH(HASH(C || identifier) || S_r.pub)`.
2. Generate `e`; mix `e.pub` into C and H.
3. `es = DH(e, S_r)` → key → encrypt our static public key (AD = H). Only the responder can read who we are.
4. `ss = DH(S_i, S_r)` (precomputed) → key → encrypt TAI64N timestamp. Proves we hold `S_i`; the timestamp
   stops replays of message 1 (responder keeps the newest per peer).
5. mac1 = MAC(HASH("mac1----" || S_r.pub), msg).

**Message 2, response (92 bytes):** sender/receiver index, ephemeral `e_r`, encrypted empty payload, macs.
- `ee = DH(e_r, e_i)`, `se = DH(e_r, S_i)`, then the PSK via KDF3; the encrypted empty payload proves the
  responder derived the same chain (and has the same PSK).
- Transport keys: `T1, T2 = KDF2(C, "")`. Initiator sends with T1, responder with T2.

**Why the responder may not send first:** it cannot know the initiator received message 2. It keeps the
new session as `next` and promotes it when the first data packet arrives on it (key confirmation). That is
why an initiator always sends something right away, a keepalive if nothing is queued.

**Forward secrecy and identity hiding:** the session keys depend on the ephemerals (`ee`); the static keys
are only sent encrypted. Compromise of a static key later does not decrypt old traffic.

**Cost:** 8 X25519 per handshake (3 DH per side plus each ephemeral public key; static-static is cached).
x/crypto X25519 took 111 µs here, so ~0.96 ms CPU for both sides.

## Data packets

`type 4 | receiver index | 64-bit counter | ChaCha20-Poly1305(padded packet)`, nonce = counter.
- Index: lets the receiver find the session without trying keys.
- Counter: never reused for a key (sending stops at 2^64 − 2^13); receiver checks a sliding window
  *after* authenticating (else forged counters could advance the window).
- Padding to 16 bytes: less length leakage.
- Cryptokey routing: on send, the destination IP picks the peer (allowed IPs, longest prefix); on receive,
  the decrypted source IP must be in that peer's allowed IPs. Test: `test_inner_source_outside_allowed_ips_dropped`.
- Roaming: endpoint = source of the latest packet that decrypted *and* passed the replay check. A replayed
  packet from an attacker does not move it (`test_replayed_packet_rejected_and_endpoint_kept`).

## Timers (whitepaper 6)

| | |
|---|---|
| REKEY_AFTER_TIME 120 s | initiator starts a new handshake on next send |
| REJECT_AFTER_TIME 180 s | session unusable |
| REKEY_TIMEOUT 5 s (+ jitter) | retransmit the initiation |
| REKEY_ATTEMPT_TIME 90 s | give up, drop staged packets |
| KEEPALIVE_TIMEOUT 10 s | received data and sent nothing → send keepalive |
| 10 + 5 = 15 s | sent data and received nothing → new handshake |

Rekey verified against the kernel in both roles: 150 s of pings, 0 lost, 2 handshakes.

## Cookies (DoS)

- mac1 is computable by anyone who knows the responder's public key: it filters junk without a DH.
- Under load, an initiation without a valid mac2 gets a cookie reply (1.2 µs) instead of a DH (121 µs).
  The cookie = MAC(rotating secret, source IP:port), so only someone who can *receive* at that address can
  use it: spoofed floods cost one MAC each.
- The reply is encrypted with a key from the responder's public key and the initiation's mac1 as AD, so
  only the real initiator can use it, and an observer can't read it.
- The client stores the cookie and adds mac2 on the next attempt, which happens at the 5 s retransmit: so
  a client under attack pays at least one REKEY_TIMEOUT (kernel: 5.1 s in the flood benchmark).

## Numbers to know (WSL2, 4 shared vCPUs: quote ratios)

- Throughput: nano-wg 0.77 → **1.54 Gbit/s** with batching (2.0×, 27% less CPU); wireguard-go 2.66; kernel 1.06.
  Batching = 31 datagrams per sendmsg, 104 per recvmmsg.
- Profile before batching: ~80% syscalls, 7% crypto.
- TUN TX drops = TCP retransmits, one for one (~25 per 5 s run).
- Handshake: 958 µs CPU for both sides; 1.17 ms initiation → response over the lab.
- Flood (~250k/s): cookies off 0/5 clients in, 10k DH/s, 2.1 cores; cookies on 4/5 in (median 12.8 s), 5 DH/s.
- Roaming: survives mid-transfer 3/3 (all three implementations); idle move → ~9.6 s, 4.6 s with keepalive 5.
- MTU: DF clear works with or without ICMP; DF set black-holes without ICMP; GSO + learned PMTU → EMSGSIZE.

## Likely hard questions

- **"Is it faster than wireguard-go?"** No: 1.54 vs 2.66 Gbit/s here. wireguard-go also uses TUN offload
  (virtio-net header: 64 KB segments in and out of the TUN device). nano-wg still pays one TUN read and one
  TUN write per 1420-byte packet; the profile says that's where the time is.
- **"Why is kernel WireGuard slower than both?"** Only on the WSL VM (~1 Gbit/s). On the GitHub runner it
  did 2.06 vs nano-wg's 1.89. I did not profile the WSL case, so I don't explain it.
- **"Did the flood-queue redesign help?"** I observed the failure (trace: cookie received, mac2 retries dropped
  in the full queue) and removed that mechanism, but over 5 runs success was 4/5 vs 3/5: within noise. What
  clearly matters is cookies on vs off (0/5).
- **"What does an attacker with a real IP do?"** Gets cookies and floods with valid mac2: nano-wg then does a
  DH per packet. Kernel and wireguard-go add a per-source-IP rate limit for cookie-validated initiations;
  nano-wg does not (listed in limits).
- **"Why clear DF?"** So that a path with a smaller MTU fragments instead of black-holing when ICMP is
  filtered (measured), same as kernel WireGuard. The cost is fragmentation; the tunnel MTU (1420) is chosen
  so that normally nothing fragments.
- **"Why does the replay check come after decryption?"** Otherwise an attacker sends a forged packet with
  counter 2^60, the window jumps, and every real packet looks old.
- **"Why can't the responder send first?"** See key confirmation above.
- **"How does SOCKS fail closed?"** `SO_BINDTODEVICE` to the tunnel interface: if it's gone the dial fails
  with ENODEV; without it the same request leaves through the normal route (tested both). DNS for `socks5h`
  names still uses the system resolver: a leak unless that resolver is reached through the tunnel.
- **"What would you add next?"** TUN offload (the throughput gap), per-IP rate limiting, IPv6 outer,
  UAPI so `wg` can configure it live, multi-queue TUN.
