package noise

import (
	"net/netip"
	"testing"
	"time"
)

func pair(t *testing.T, psk PSK) (si, sr *Static, pi, pr *PeerKeys) {
	ki, _ := NewPrivateKey()
	kr, _ := NewPrivateKey()
	si, sr = NewStatic(ki), NewStatic(kr)
	var err error
	if pi, err = NewPeerKeys(si, sr.Public, psk); err != nil { // initiator's view of responder
		t.Fatal(err)
	}
	if pr, err = NewPeerKeys(sr, si.Public, psk); err != nil {
		t.Fatal(err)
	}
	return
}

func TestHandshakeKeysMatch(t *testing.T) {
	for _, psk := range []PSK{{}, {1, 2, 3}} {
		si, sr, pi, pr := pair(t, psk)
		m1 := make([]byte, InitiationSize)
		hi, err := CreateInitiation(si, pi, 7, time.Now(), m1)
		if err != nil {
			t.Fatal(err)
		}
		hr, got, err := ConsumeInitiation(sr, m1, func(p PublicKey) *PeerKeys {
			if p == si.Public {
				return pr
			}
			return nil
		})
		if err != nil || got != pr || hr.RemoteIndex != 7 {
			t.Fatalf("consume initiation: %v", err)
		}
		m2 := make([]byte, ResponseSize)
		kr, err := CreateResponse(hr, pr, 9, m2)
		if err != nil {
			t.Fatal(err)
		}
		ki, err := ConsumeResponse(hi, si, pi, m2)
		if err != nil {
			t.Fatal(err)
		}
		if ki.Send != kr.Recv || ki.Recv != kr.Send || ki.Send == ki.Recv {
			t.Fatal("transport keys do not pair up")
		}
		if ki.RemoteIndex != 9 || kr.RemoteIndex != 7 {
			t.Fatal("indices")
		}
	}
}

func TestPSKMismatchFails(t *testing.T) {
	si, sr, pi, _ := pair(t, PSK{1})
	prWrong, _ := NewPeerKeys(sr, si.Public, PSK{2})
	m1 := make([]byte, InitiationSize)
	hi, _ := CreateInitiation(si, pi, 1, time.Now(), m1)
	hr, _, err := ConsumeInitiation(sr, m1, func(PublicKey) *PeerKeys { return prWrong })
	if err != nil {
		t.Fatal(err) // the PSK only enters at message 2
	}
	m2 := make([]byte, ResponseSize)
	CreateResponse(hr, prWrong, 2, m2)
	if _, err := ConsumeResponse(hi, si, pi, m2); err == nil {
		t.Fatal("response with a different PSK was accepted")
	}
}

func TestTamperedInitiationRejected(t *testing.T) {
	si, sr, pi, pr := pair(t, PSK{})
	for _, off := range []int{8, 40, 87, 88, 115} {
		m1 := make([]byte, InitiationSize)
		CreateInitiation(si, pi, 1, time.Now(), m1)
		m1[off] ^= 1
		if _, _, err := ConsumeInitiation(sr, m1, func(PublicKey) *PeerKeys { return pr }); err == nil {
			t.Fatalf("flip at %d accepted", off)
		}
	}
}

func TestTimestampMonotonic(t *testing.T) {
	a := Timestamp(time.Unix(1000, 0))
	b := Timestamp(time.Unix(1000, 500_000_000))
	if !TimestampAfter(b, a) || TimestampAfter(a, b) || TimestampAfter(a, a) {
		t.Fatal("ordering")
	}
}

func TestCookieRoundTrip(t *testing.T) {
	si, sr, pi, _ := pair(t, PSK{})
	_ = pi
	now := time.Now()
	checker := NewCookieChecker(sr.Public)
	gen := NewCookieGenerator(sr.Public)
	src := netip.MustParseAddrPort("192.0.2.1:51820")

	m1 := make([]byte, InitiationSize)
	CreateInitiation(si, pi, 1, now, m1)
	gen.AddMACs(m1, now)
	if !checker.CheckMAC1(m1) {
		t.Fatal("mac1 rejected")
	}
	if checker.CheckMAC2(m1, src, now) {
		t.Fatal("mac2 accepted without a cookie")
	}
	reply := checker.CreateReply(m1, src, now)
	if err := gen.ConsumeReply(reply, now); err != nil {
		t.Fatal(err)
	}
	m1b := make([]byte, InitiationSize)
	CreateInitiation(si, pi, 2, now, m1b)
	gen.AddMACs(m1b, now)
	if !checker.CheckMAC2(m1b, src, now) {
		t.Fatal("mac2 with cookie rejected")
	}
	if checker.CheckMAC2(m1b, netip.MustParseAddrPort("192.0.2.2:51820"), now) {
		t.Fatal("cookie valid for another source address")
	}
	// A reply is bound to the mac1 it answered.
	if err := gen.ConsumeReply(reply, now); err == nil {
		t.Fatal("stale cookie reply accepted")
	}
	// mac1 keyed to someone else's public key fails.
	other := NewCookieGenerator(si.Public)
	other.AddMACs(m1b, now)
	if checker.CheckMAC1(m1b) {
		t.Fatal("mac1 for another key accepted")
	}
}

func BenchmarkHandshake(b *testing.B) {
	ki, _ := NewPrivateKey()
	kr, _ := NewPrivateKey()
	si, sr := NewStatic(ki), NewStatic(kr)
	pi, _ := NewPeerKeys(si, sr.Public, PSK{})
	pr, _ := NewPeerKeys(sr, si.Public, PSK{})
	m1 := make([]byte, InitiationSize)
	m2 := make([]byte, ResponseSize)
	for i := 0; i < b.N; i++ {
		hi, _ := CreateInitiation(si, pi, 1, time.Now(), m1)
		hr, _, _ := ConsumeInitiation(sr, m1, func(PublicKey) *PeerKeys { return pr })
		CreateResponse(hr, pr, 2, m2)
		if _, err := ConsumeResponse(hi, si, pi, m2); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConsumeInitiation(b *testing.B) {
	ki, _ := NewPrivateKey()
	kr, _ := NewPrivateKey()
	si, sr := NewStatic(ki), NewStatic(kr)
	pi, _ := NewPeerKeys(si, sr.Public, PSK{})
	pr, _ := NewPeerKeys(sr, si.Public, PSK{})
	m1 := make([]byte, InitiationSize)
	CreateInitiation(si, pi, 1, time.Now(), m1)
	for i := 0; i < b.N; i++ {
		ConsumeInitiation(sr, m1, func(PublicKey) *PeerKeys { return pr })
	}
}

func BenchmarkCookieReply(b *testing.B) {
	kr, _ := NewPrivateKey()
	c := NewCookieChecker(kr.Public())
	m1 := make([]byte, InitiationSize)
	src := netip.MustParseAddrPort("192.0.2.1:1")
	now := time.Now()
	for i := 0; i < b.N; i++ {
		c.CheckMAC1(m1)
		c.CreateReply(m1, src, now)
	}
}

func BenchmarkX25519(b *testing.B) {
	k, _ := NewPrivateKey()
	p := k.Public()
	for i := 0; i < b.N; i++ {
		dh(&k, p[:])
	}
}

func BenchmarkKDF3(b *testing.B) {
	var key [32]byte
	for i := 0; i < b.N; i++ {
		kdf(key[:], key[:], 3)
	}
}
