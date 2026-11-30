// Package noise implements the WireGuard handshake: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s
// (whitepaper section 5.4), the transport key derivation, and the message formats.
//
// One handshake is two messages. The initiator knows the responder's static public key in
// advance (the "K" in IK) and sends its own static key encrypted (the "I"). After message 2
// both sides hold the same chaining key and split it into a send key and a receive key.
//
//	initiator                                responder
//	  e, es, s, ss, {timestamp}   ──148B──▶   (1 DH: es; ss is precomputed per peer)
//	                              ◀──92B───   e, ee, se, psk, {}
//	  data, counter 0..           ────────▶   (responder may send only after this arrives)
package noise

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	Construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	Identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	LabelMAC1    = "mac1----"
	LabelCookie  = "cookie--"
)

// Message types and sizes (whitepaper 5.4.2 - 5.4.6).
const (
	TypeInitiation = 1
	TypeResponse   = 2
	TypeCookie     = 3
	TypeData       = 4

	InitiationSize = 148 // 4 type + 4 sender + 32 e + 48 static + 28 timestamp + 16 mac1 + 16 mac2
	ResponseSize   = 92  // 4 type + 4 sender + 4 receiver + 32 e + 16 empty + 16 mac1 + 16 mac2
	CookieSize     = 64  // 4 type + 4 receiver + 24 nonce + 32 cookie
	DataHeaderSize = 16  // 4 type + 4 receiver + 8 counter
	TagSize        = 16
)

type (
	PrivateKey [32]byte
	PublicKey  [32]byte
	PSK        [32]byte
)

func NewPrivateKey() (k PrivateKey, err error) {
	if _, err = rand.Read(k[:]); err != nil {
		return
	}
	// Clamp as wg genkey does (X25519 clamps internally too; this keeps keys byte-identical).
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return
}

func (k *PrivateKey) Public() (p PublicKey) {
	pub, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(p[:], pub)
	return
}

// dh fails on low-order points (all-zero output), which the whitepaper requires rejecting.
func dh(priv *PrivateKey, pub []byte) ([32]byte, error) {
	var out [32]byte
	s, err := curve25519.X25519(priv[:], pub)
	if err != nil {
		return out, err
	}
	copy(out[:], s)
	return out, nil
}

// ---- primitives: HASH, MAC, HMAC, KDF ----

func Hash(parts ...[]byte) (out [32]byte) {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	h.Sum(out[:0])
	return
}

// MAC is keyed BLAKE2s with a 16-byte output (used for mac1, mac2 and cookies).
func MAC(key []byte, parts ...[]byte) (out [16]byte) {
	h, _ := blake2s.New128(key)
	for _, p := range parts {
		h.Write(p)
	}
	h.Sum(out[:0])
	return
}

func newBlake() hash.Hash { h, _ := blake2s.New256(nil); return h }

func hmacSum(key []byte, parts ...[]byte) (out [32]byte) {
	m := hmac.New(newBlake, key)
	for _, p := range parts {
		m.Write(p)
	}
	m.Sum(out[:0])
	return
}

// kdf is HKDF with HMAC-BLAKE2s: n outputs of 32 bytes each.
func kdf(key []byte, input []byte, n int) [3][32]byte {
	var out [3][32]byte
	prk := hmacSum(key, input)
	prev := []byte{}
	for i := 0; i < n; i++ {
		out[i] = hmacSum(prk[:], prev, []byte{byte(i + 1)})
		prev = out[i][:]
	}
	return out
}

func aeadSeal(key [32]byte, counter uint64, plain, ad []byte) []byte {
	a, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return a.Seal(nil, nonce[:], plain, ad)
}

func aeadOpen(key [32]byte, counter uint64, ct, ad []byte) ([]byte, error) {
	a, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return a.Open(nil, nonce[:], ct, ad)
}

var (
	initialChain = Hash([]byte(Construction))
	initialHash  = Hash(initialChain[:], []byte(Identifier))
)

// ---- TAI64N timestamps: the initiation's replay protection ----

// Timestamp returns TAI64N for now. The nanoseconds are rounded down to ~16 ms, as both
// reference implementations do, so the value does not leak a fine-grained clock.
func Timestamp(t time.Time) (ts [12]byte) {
	binary.BigEndian.PutUint64(ts[:8], 0x400000000000000a+uint64(t.Unix()))
	binary.BigEndian.PutUint32(ts[8:], uint32(t.Nanosecond())&^0xffffff)
	return
}

// ---- static identity, shared by all handshakes of a device ----

type Static struct {
	Private PrivateKey
	Public  PublicKey
	hash0   [32]byte // HASH(initialHash || own public key): the responder's starting hash
}

func NewStatic(priv PrivateKey) *Static {
	s := &Static{Private: priv, Public: priv.Public()}
	s.hash0 = Hash(initialHash[:], s.Public[:])
	return s
}

// PeerKeys is what the handshake needs to know about the other side.
type PeerKeys struct {
	Public PublicKey
	PSK    PSK
	ss     [32]byte // DH(our static, their static), precomputed: saves one DH per handshake
	hash0  [32]byte // HASH(initialHash || their public key): the initiator's starting hash
}

func NewPeerKeys(s *Static, pub PublicKey, psk PSK) (*PeerKeys, error) {
	ss, err := dh(&s.Private, pub[:])
	if err != nil {
		return nil, errors.New("peer public key is a low-order point")
	}
	return &PeerKeys{Public: pub, PSK: psk, ss: ss, hash0: Hash(initialHash[:], pub[:])}, nil
}

// Handshake is the in-flight state of one handshake, held by whichever side is waiting.
type Handshake struct {
	chain, hash [32]byte
	ephemeral   PrivateKey
	remoteEph   PublicKey
	LocalIndex  uint32
	RemoteIndex uint32
	Timestamp   [12]byte // the initiation's timestamp (responder side)
}

// Keys are the two transport keys a completed handshake produces.
type Keys struct {
	Send, Recv  [32]byte
	LocalIndex  uint32
	RemoteIndex uint32
}

var ErrDecrypt = errors.New("handshake: authentication failed")

// CreateInitiation fills msg[0:116] (everything before mac1) and returns the state to keep.
func CreateInitiation(s *Static, p *PeerKeys, localIndex uint32, now time.Time, msg []byte) (*Handshake, error) {
	hs := &Handshake{chain: initialChain, hash: p.hash0, LocalIndex: localIndex}
	var err error
	if hs.ephemeral, err = NewPrivateKey(); err != nil {
		return nil, err
	}
	epub := hs.ephemeral.Public()

	binary.LittleEndian.PutUint32(msg[0:4], TypeInitiation)
	binary.LittleEndian.PutUint32(msg[4:8], localIndex)
	copy(msg[8:40], epub[:])
	hs.chain = kdf(hs.chain[:], epub[:], 1)[0]
	hs.hash = Hash(hs.hash[:], epub[:])

	es, err := dh(&hs.ephemeral, p.Public[:])
	if err != nil {
		return nil, err
	}
	k := kdf(hs.chain[:], es[:], 2)
	hs.chain = k[0]
	encStatic := aeadSeal(k[1], 0, s.Public[:], hs.hash[:])
	copy(msg[40:88], encStatic)
	hs.hash = Hash(hs.hash[:], encStatic)

	k = kdf(hs.chain[:], p.ss[:], 2)
	hs.chain = k[0]
	ts := Timestamp(now)
	encTS := aeadSeal(k[1], 0, ts[:], hs.hash[:])
	copy(msg[88:116], encTS)
	hs.hash = Hash(hs.hash[:], encTS)
	return hs, nil
}

// ConsumeInitiation runs the responder side of message 1. lookup maps the decrypted
// initiator static key to its PeerKeys (nil: unknown peer). Costs one DH.
func ConsumeInitiation(s *Static, msg []byte, lookup func(PublicKey) *PeerKeys) (*Handshake, *PeerKeys, error) {
	hs := &Handshake{chain: initialChain, hash: s.hash0}
	hs.RemoteIndex = binary.LittleEndian.Uint32(msg[4:8])
	copy(hs.remoteEph[:], msg[8:40])
	hs.chain = kdf(hs.chain[:], hs.remoteEph[:], 1)[0]
	hs.hash = Hash(hs.hash[:], hs.remoteEph[:])

	es, err := dh(&s.Private, hs.remoteEph[:])
	if err != nil {
		return nil, nil, err
	}
	k := kdf(hs.chain[:], es[:], 2)
	hs.chain = k[0]
	static, err := aeadOpen(k[1], 0, msg[40:88], hs.hash[:])
	if err != nil {
		return nil, nil, ErrDecrypt
	}
	hs.hash = Hash(hs.hash[:], msg[40:88])
	var pub PublicKey
	copy(pub[:], static)
	p := lookup(pub)
	if p == nil {
		return nil, nil, errors.New("handshake: unknown peer")
	}

	k = kdf(hs.chain[:], p.ss[:], 2)
	hs.chain = k[0]
	ts, err := aeadOpen(k[1], 0, msg[88:116], hs.hash[:])
	if err != nil {
		return nil, nil, ErrDecrypt
	}
	copy(hs.Timestamp[:], ts)
	hs.hash = Hash(hs.hash[:], msg[88:116])
	return hs, p, nil
}

// CreateResponse fills msg[0:60] and returns the responder's transport keys. Costs two DH
// plus generating the ephemeral.
func CreateResponse(hs *Handshake, p *PeerKeys, localIndex uint32, msg []byte) (*Keys, error) {
	var err error
	if hs.ephemeral, err = NewPrivateKey(); err != nil {
		return nil, err
	}
	hs.LocalIndex = localIndex
	epub := hs.ephemeral.Public()
	binary.LittleEndian.PutUint32(msg[0:4], TypeResponse)
	binary.LittleEndian.PutUint32(msg[4:8], localIndex)
	binary.LittleEndian.PutUint32(msg[8:12], hs.RemoteIndex)
	copy(msg[12:44], epub[:])
	hs.chain = kdf(hs.chain[:], epub[:], 1)[0]
	hs.hash = Hash(hs.hash[:], epub[:])

	ee, err := dh(&hs.ephemeral, hs.remoteEph[:])
	if err != nil {
		return nil, err
	}
	hs.chain = kdf(hs.chain[:], ee[:], 1)[0]
	se, err := dh(&hs.ephemeral, p.Public[:])
	if err != nil {
		return nil, err
	}
	hs.chain = kdf(hs.chain[:], se[:], 1)[0]

	k := kdf(hs.chain[:], p.PSK[:], 3)
	hs.chain = k[0]
	hs.hash = Hash(hs.hash[:], k[1][:])
	empty := aeadSeal(k[2], 0, nil, hs.hash[:])
	copy(msg[44:60], empty)
	hs.hash = Hash(hs.hash[:], empty)

	t := kdf(hs.chain[:], nil, 2)
	return &Keys{Recv: t[0], Send: t[1], LocalIndex: localIndex, RemoteIndex: hs.RemoteIndex}, nil
}

// ConsumeResponse runs the initiator side of message 2 and returns its transport keys.
func ConsumeResponse(hs *Handshake, s *Static, p *PeerKeys, msg []byte) (*Keys, error) {
	var repub PublicKey
	copy(repub[:], msg[12:44])
	chain, h := hs.chain, hs.hash
	chain = kdf(chain[:], repub[:], 1)[0]
	h = Hash(h[:], repub[:])

	ee, err := dh(&hs.ephemeral, repub[:])
	if err != nil {
		return nil, err
	}
	chain = kdf(chain[:], ee[:], 1)[0]
	se, err := dh(&s.Private, repub[:])
	if err != nil {
		return nil, err
	}
	chain = kdf(chain[:], se[:], 1)[0]

	k := kdf(chain[:], p.PSK[:], 3)
	chain = k[0]
	h = Hash(h[:], k[1][:])
	if _, err := aeadOpen(k[2], 0, msg[44:60], h[:]); err != nil {
		return nil, ErrDecrypt
	}
	t := kdf(chain[:], nil, 2)
	return &Keys{Send: t[0], Recv: t[1], LocalIndex: hs.LocalIndex,
		RemoteIndex: binary.LittleEndian.Uint32(msg[4:8])}, nil
}

// TimestampAfter reports whether a is strictly later than b (both TAI64N, big-endian).
func TimestampAfter(a, b [12]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func Equal16(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
