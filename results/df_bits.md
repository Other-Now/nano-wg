# DF bit on the wire with UDP GSO (one-off capture)

nano-wg with `-pmtu want` (DF requested on the socket), 1400-byte r-s link, ICMP frag-needed
dropped, 2 s iperf3. AF_PACKET capture on r's client-facing interface, outer IPv4 packets:

| outer packet | count |
|---|---|
| DF set, <= 1400 bytes | 1268 |
| DF clear, > 1400 bytes | 1728 |
| DF set, > 1400 bytes | 4 |

The large packets came from GSO sends: the kernel sets DF only when the whole skb fits the
MTU, and a 60 KB GSO super-packet never does, so its segments leave with DF clear and r
fragments them. The 4 DF-set large packets were single-datagram sends; those are what the
black hole eats. So with DF requested, TCP in the "ICMP dropped" row of mtu.md worked by
accident, and a ping of the same size did not.
