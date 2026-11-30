package device

import (
	"crypto/cipher"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/Other-Now/nano-wg/noise"
	"github.com/Other-Now/nano-wg/replay"
)

// keypair is one session: two keys, a send counter and a receive replay window.
type keypair struct {
	send, recv              cipher.AEAD
	sendCounter             atomic.Uint64
	replayMu                sync.Mutex
	replay                  replay.Window
	localIndex, remoteIndex uint32
	created                 time.Time
	initiator               bool
}

func newKeypair(k *noise.Keys, initiator bool, now time.Time) *keypair {
	s, _ := chacha20poly1305.New(k.Send[:])
	r, _ := chacha20poly1305.New(k.Recv[:])
	return &keypair{send: s, recv: r, localIndex: k.LocalIndex, remoteIndex: k.RemoteIndex,
		created: now, initiator: initiator}
}

type Peer struct {
	dev       *Device
	keys      *noise.PeerKeys
	cookies   *noise.CookieGenerator
	allowed   []netip.Prefix
	keepalive time.Duration

	mu       sync.Mutex
	endpoint netip.AddrPort
	// Three sessions, as in the whitepaper: current (send + receive), previous (receive only,
	// so packets in flight during a rekey still decrypt), next (responder side, waiting for
	// the initiator's first packet before it may be used for sending).
	current, previous, next *keypair

	hs         *noise.Handshake // our in-flight initiation
	hsStarted  time.Time        // first attempt of this round (REKEY_ATTEMPT_TIME)
	hsLastSent time.Time
	hsAttempts int
	staged     [][]byte

	lastTimestamp [12]byte // newest initiation timestamp accepted from this peer
	lastInitRecv  time.Time

	lastSent, lastRecv time.Time
	recvUnanswered     time.Time // data received, nothing sent since: passive keepalive due at +10 s
	sentUnanswered     time.Time // data sent, nothing received since: new handshake at +15 s
}

// installCurrent makes kp the sending session. Caller holds p.mu.
func (p *Peer) installCurrent(kp *keypair) {
	if p.previous != nil {
		p.dev.dropIndex(p.previous.localIndex)
	}
	if p.next != nil && p.next != kp {
		p.dev.dropIndex(p.next.localIndex)
	}
	p.previous, p.current, p.next = p.current, kp, nil
}

func sessionUsable(kp *keypair, now time.Time) bool {
	return kp != nil && now.Sub(kp.created) < RejectAfterTime && kp.sendCounter.Load() < replay.RejectAfterMessages
}

// send encrypts one IP packet (nil = keepalive) and sends it, or stages it and starts a
// handshake if there is no usable session. out is scratch space.
func (p *Peer) send(pkt []byte, out []byte) {
	n, ep, ok := p.seal(pkt, out)
	if !ok {
		return
	}
	p.dev.Stats.TxSyscalls.Add(1)
	if _, err := p.dev.conn.WriteToUDPAddrPort(out[:n], ep); err != nil {
		p.dev.noteSendError(err)
	} else if pkt != nil {
		p.dev.Stats.TxPackets.Add(1)
		p.dev.Stats.TxBytes.Add(uint64(len(pkt)))
	}
}

// seal writes the data message for pkt into out and returns its length and destination.
// ok is false if the packet was staged instead (no session yet).
func (p *Peer) seal(pkt []byte, out []byte) (n int, ep netip.AddrPort, ok bool) {
	now := time.Now()
	p.mu.Lock()
	kp := p.current
	if !sessionUsable(kp, now) || !p.endpoint.IsValid() {
		if pkt != nil {
			if len(p.staged) == maxStaged {
				p.staged = p.staged[1:]
			}
			p.staged = append(p.staged, append([]byte(nil), pkt...))
		}
		// A responder holding fresh "next" keys only has to wait for the initiator's first packet.
		waiting := p.next != nil && now.Sub(p.next.created) < RekeyTimeout
		p.mu.Unlock()
		if !waiting {
			p.initiate(now, false)
		}
		return 0, ep, false
	}
	ep = p.endpoint
	p.lastSent = now
	p.recvUnanswered = time.Time{}
	if pkt != nil && p.sentUnanswered.IsZero() {
		p.sentUnanswered = now
	}
	counter := kp.sendCounter.Add(1) - 1
	rekey := kp.initiator && (now.Sub(kp.created) > RekeyAfterTime || counter > RekeyAfterMessages)
	p.mu.Unlock()

	// Plaintext is padded to a multiple of 16 so packet sizes leak less.
	padded := (len(pkt) + 15) &^ 15
	hdr := out[:noise.DataHeaderSize]
	binary.LittleEndian.PutUint32(hdr[0:4], noise.TypeData)
	binary.LittleEndian.PutUint32(hdr[4:8], kp.remoteIndex)
	binary.LittleEndian.PutUint64(hdr[8:16], counter)
	plain := out[noise.DataHeaderSize : noise.DataHeaderSize+padded]
	copy(plain, pkt)
	clear(plain[len(pkt):])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	sealed := kp.send.Seal(plain[:0], nonce[:], plain, nil)
	if rekey {
		p.initiate(now, false)
	}
	return noise.DataHeaderSize + len(sealed), ep, true
}

// initiate sends a handshake initiation unless one went out less than REKEY_TIMEOUT ago
// (retry = the timer's retransmission, which is due exactly then).
func (p *Peer) initiate(now time.Time, retry bool) {
	d := p.dev
	p.mu.Lock()
	if !p.endpoint.IsValid() || (!retry && p.hs != nil && now.Sub(p.hsLastSent) < RekeyTimeout) {
		p.mu.Unlock()
		return
	}
	if p.hs != nil {
		d.dropIndex(p.hs.LocalIndex)
	}
	msg := make([]byte, noise.InitiationSize)
	idx := d.newIndex(indexEntry{peer: p})
	hs, err := noise.CreateInitiation(d.static, p.keys, idx, now, msg)
	if err != nil {
		d.dropIndex(idx)
		p.mu.Unlock()
		return
	}
	if p.hs == nil {
		p.hsStarted = now
	}
	p.hs, p.hsLastSent = hs, now
	p.hsAttempts++
	ep := p.endpoint
	p.mu.Unlock()
	p.cookies.AddMACs(msg, now)
	d.conn.WriteToUDPAddrPort(msg, ep)
	d.debugf("sent initiation to %v (attempt %d)", ep, p.hsAttempts)
}

// tick runs the whitepaper's timers (section 6.2 - 6.5) for one peer.
func (p *Peer) tick(now time.Time) {
	d := p.dev
	p.mu.Lock()
	var retry, keepalive, newHandshake bool
	if p.hs != nil && now.Sub(p.hsLastSent) >= RekeyTimeout+time.Duration(rand.IntN(334))*time.Millisecond {
		if now.Sub(p.hsStarted) > RekeyAttemptTime {
			d.logf("handshake did not complete after %v; giving up, dropping %d packets", RekeyAttemptTime, len(p.staged))
			d.dropIndex(p.hs.LocalIndex)
			p.hs, p.staged, p.hsAttempts = nil, nil, 0
		} else {
			retry = true
		}
	}
	// Passive keepalive: we received data and have not sent anything for 10 s.
	if !p.recvUnanswered.IsZero() && now.Sub(p.recvUnanswered) >= KeepaliveTimeout {
		keepalive = true
		p.recvUnanswered = time.Time{}
	}
	// We sent data and heard nothing for 15 s: the session or the endpoint may be dead.
	if !p.sentUnanswered.IsZero() && now.Sub(p.sentUnanswered) >= KeepaliveTimeout+RekeyTimeout {
		newHandshake = true
		p.sentUnanswered = time.Time{}
	}
	if p.keepalive > 0 && now.Sub(p.lastSent) >= p.keepalive {
		keepalive = true
	}
	// Expire sessions three times past REJECT_AFTER_TIME (whitepaper 6.3).
	for _, kp := range []**keypair{&p.previous, &p.current, &p.next} {
		if *kp != nil && now.Sub((*kp).created) > 3*RejectAfterTime {
			d.dropIndex((*kp).localIndex)
			*kp = nil
		}
	}
	p.mu.Unlock()
	if keepalive || newHandshake {
		d.debugf("timer: keepalive=%v new-handshake=%v", keepalive, newHandshake)
	}
	if retry {
		p.initiate(now, true)
	}
	if newHandshake {
		p.initiate(now, false)
	}
	if keepalive {
		p.send(nil, make([]byte, 64))
	}
}
