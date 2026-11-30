package noise

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// The two MACs at the end of every handshake message (whitepaper 5.4.4, 5.4.7).
//
//   mac1 = MAC(HASH("mac1----" || receiver's public key), msg up to mac1)
//     Anyone who knows the receiver's public key can compute it, so it only proves that
//     the sender knows who it is talking to. It lets a responder drop junk without doing a DH.
//   mac2 = MAC(cookie, msg up to mac2), or zeros if the sender has no cookie
//     The cookie is MAC(secret that rotates every 2 minutes, sender IP || port). A responder
//     under load answers an initiation without a valid mac2 with an encrypted cookie instead
//     of doing any DH work. Only someone who can receive packets at that IP gets the cookie,
//     so a flood from spoofed addresses costs the responder one MAC and one small reply each.

const CookieLifetime = 120 * time.Second

// CookieChecker is the receiving side: verifies macs on incoming handshake messages and
// makes cookie replies. One per device.
type CookieChecker struct {
	mac1Key   [32]byte
	cookieKey [32]byte

	mu         sync.Mutex
	secret     [32]byte
	secretTime time.Time
}

func NewCookieChecker(own PublicKey) *CookieChecker {
	return &CookieChecker{
		mac1Key:   Hash([]byte(LabelMAC1), own[:]),
		cookieKey: Hash([]byte(LabelCookie), own[:]),
	}
}

// CheckMAC1 is cheap (one keyed BLAKE2s over ~116 bytes) and runs before anything else.
func (c *CookieChecker) CheckMAC1(msg []byte) bool {
	n := len(msg)
	m := MAC(c.mac1Key[:], msg[:n-32])
	return Equal16(m[:], msg[n-32:n-16])
}

func addrBytes(src netip.AddrPort) []byte {
	ip := src.Addr().Unmap().AsSlice()
	return binary.BigEndian.AppendUint16(ip, src.Port())
}

func (c *CookieChecker) cookie(src netip.AddrPort, now time.Time) [16]byte {
	c.mu.Lock()
	if now.Sub(c.secretTime) > CookieLifetime {
		rand.Read(c.secret[:])
		c.secretTime = now
	}
	secret := c.secret
	c.mu.Unlock()
	return MAC(secret[:], addrBytes(src))
}

func (c *CookieChecker) CheckMAC2(msg []byte, src netip.AddrPort, now time.Time) bool {
	n := len(msg)
	ck := c.cookie(src, now)
	m := MAC(ck[:], msg[:n-16])
	return Equal16(m[:], msg[n-16:])
}

// CreateReply builds the 64-byte cookie reply for the handshake message msg from src.
// The cookie is encrypted with XChaCha20-Poly1305 under a key derived from our public key,
// with the message's mac1 as associated data: only the real initiator (who computed that
// mac1) can use the reply, and an observer cannot read the cookie.
func (c *CookieChecker) CreateReply(msg []byte, src netip.AddrPort, now time.Time) []byte {
	n := len(msg)
	ck := c.cookie(src, now)
	out := make([]byte, CookieSize)
	binary.LittleEndian.PutUint32(out[0:4], TypeCookie)
	copy(out[4:8], msg[4:8]) // receiver = the sender index of the message we are answering
	rand.Read(out[8:32])
	a, _ := chacha20poly1305.NewX(c.cookieKey[:])
	a.Seal(out[32:32], out[8:32], ck[:], msg[n-32:n-16])
	return out
}

// CookieGenerator is the sending side, one per peer: adds mac1/mac2 to our handshake
// messages and stores cookies that peer sends us.
type CookieGenerator struct {
	mac1Key   [32]byte
	cookieKey [32]byte

	mu         sync.Mutex
	lastMAC1   [16]byte
	haveMAC1   bool
	cookie     [16]byte
	cookieTime time.Time
}

func NewCookieGenerator(peer PublicKey) *CookieGenerator {
	return &CookieGenerator{
		mac1Key:   Hash([]byte(LabelMAC1), peer[:]),
		cookieKey: Hash([]byte(LabelCookie), peer[:]),
	}
}

// AddMACs writes mac1 and (if we hold a fresh cookie) mac2 into the last 32 bytes of msg.
func (g *CookieGenerator) AddMACs(msg []byte, now time.Time) {
	n := len(msg)
	m1 := MAC(g.mac1Key[:], msg[:n-32])
	copy(msg[n-32:n-16], m1[:])
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastMAC1, g.haveMAC1 = m1, true
	if !g.cookieTime.IsZero() && now.Sub(g.cookieTime) < CookieLifetime-5*time.Second {
		m2 := MAC(g.cookie[:], msg[:n-16])
		copy(msg[n-16:], m2[:])
	} else {
		clear(msg[n-16:])
	}
}

func (g *CookieGenerator) ConsumeReply(reply []byte, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.haveMAC1 {
		return errors.New("cookie reply without a sent handshake")
	}
	a, _ := chacha20poly1305.NewX(g.cookieKey[:])
	ck, err := a.Open(nil, reply[8:32], reply[32:64], g.lastMAC1[:])
	if err != nil {
		return err
	}
	copy(g.cookie[:], ck)
	g.cookieTime = now
	g.haveMAC1 = false
	return nil
}

// HasCookie is for tests and stats.
func (g *CookieGenerator) HasCookie(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.cookieTime.IsZero() && now.Sub(g.cookieTime) < CookieLifetime
}
