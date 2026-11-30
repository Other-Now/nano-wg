# Rekey across REKEY_AFTER_TIME

ping every 0.5 s for 150 s through a fresh tunnel; the initiator must rehandshake at 120 s.

| pairing | ping result | handshakes completed by nano-wg |
|---|---|---|
| nano-wg client (initiator) vs kernel | 300 packets transmitted, 300 received, 0% packet loss, time 151976ms | 2 |
| nano-wg server (responder) vs kernel | 300 packets transmitted, 300 received, 0% packet loss, time 151442ms | 2 |
