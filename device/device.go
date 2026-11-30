// Package device is the WireGuard data plane: a TUN interface on one side, a UDP socket on
// the other, and per-peer sessions in between.
//
// Goroutines:
//
//	tunLoop        read IP packet from TUN → pick peer by destination (allowed IPs) → encrypt → UDP
//	udpLoop        read UDP datagram → data: decrypt, replay check, source check → TUN
//	               → handshake/cookie: queue for the handshake workers (drop if full)
//	handshakeWorker  mac1 → (under load: mac2 or answer with a cookie) → Noise → respond
//	timerLoop      every 100 ms: retransmit, rekey, keepalives, expiry (whitepaper section 6)
package device

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Other-Now/nano-wg/config"
	"github.com/Other-Now/nano-wg/noise"
	"github.com/Other-Now/nano-wg/tun"
)

// Timer constants from the whitepaper, section 6.1.
const (
	RekeyAfterMessages = uint64(1) << 60
	RekeyAfterTime     = 120 * time.Second
	RejectAfterTime    = 180 * time.Second
	RekeyAttemptTime   = 90 * time.Second
	RekeyTimeout       = 5 * time.Second
	KeepaliveTimeout   = 10 * time.Second

	maxStaged          = 128                  // packets held while a handshake is in flight
	initiationMinGap   = 20 * time.Millisecond // accept at most 50 initiations/s per peer
	handshakeQueueSize = 1024
)

type Options struct {
	Cookies    string // "auto" (under load only), "off", "always"
	PMTUDisc   string // "dont": never set DF on outer packets (kernel WireGuard); "want": Linux UDP default
	StatsPath  string // if set, JSON counters are written there every second
	Workers    int    // handshake workers; 0 = NumCPU
	Batch      bool   // drain the TUN queue and send runs with UDP GSO; receive with UDP GRO
	// MACsInWorkers restores the first design (mac1/mac2 checked after queueing), kept only
	// so the flood benchmark can compare the two.
	MACsInWorkers bool
	// NoEMSGSIZEFallback restores the first batched sender (a GSO run rejected with
	// EMSGSIZE was dropped), kept only for the MTU benchmark.
	NoEMSGSIZEFallback bool
	Log        *log.Logger
	Verbose    bool
}

type Stats struct {
	RxPackets, TxPackets, RxBytes, TxBytes atomic.Uint64
	RxAuthFail, RxReplay, RxBadSource      atomic.Uint64
	HsInitRecv, HsMAC1Fail, HsQueueDrop    atomic.Uint64
	HsConsumed                             atomic.Uint64 // initiations that reached the DH
	CookiesSent, CookiesRecv               atomic.Uint64
	Handshakes                             atomic.Uint64 // completed, either role
	LastHandshakeRTTMicros                 atomic.Int64
	TxSyscalls, RxSyscalls                 atomic.Uint64 // UDP sends/receives: packets per syscall
	TxErrors                               atomic.Uint64
}

type rxHandshake struct {
	msg []byte
	src netip.AddrPort
}

type indexEntry struct {
	peer *Peer
	kp   *keypair // nil while it names an in-flight initiation
}

type Device struct {
	opt     Options
	tun     *tun.Device
	conn    *net.UDPConn
	static  *noise.Static
	checker *noise.CookieChecker
	peers   []*Peer
	byKey   map[noise.PublicKey]*Peer

	idxMu   sync.Mutex
	indices map[uint32]indexEntry

	hsQueue        chan rxHandshake
	cookieQueue    chan rxHandshake
	underLoadUntil atomic.Int64
	Stats          Stats
	sendErrSeen    sync.Map
	closed         chan struct{}
}

func New(t *tun.Device, cfg *config.Config, opt Options) (*Device, error) {
	if opt.Log == nil {
		opt.Log = log.New(os.Stderr, "", log.Lmicroseconds)
	}
	if opt.Workers == 0 {
		opt.Workers = runtime.NumCPU()
	}
	d := &Device{
		opt: opt, tun: t,
		static:  noise.NewStatic(cfg.PrivateKey),
		byKey:   map[noise.PublicKey]*Peer{},
		indices: map[uint32]indexEntry{},
		hsQueue: make(chan rxHandshake, handshakeQueueSize),
		cookieQueue: make(chan rxHandshake, handshakeQueueSize),
		closed:  make(chan struct{}),
	}
	d.checker = noise.NewCookieChecker(d.static.Public)
	for _, pc := range cfg.Peers {
		keys, err := noise.NewPeerKeys(d.static, pc.PublicKey, pc.PSK)
		if err != nil {
			return nil, err
		}
		p := &Peer{dev: d, keys: keys, cookies: noise.NewCookieGenerator(pc.PublicKey),
			allowed: pc.AllowedIPs, endpoint: pc.Endpoint, keepalive: pc.PersistentKeepalive}
		d.peers = append(d.peers, p)
		d.byKey[pc.PublicKey] = p
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(cfg.ListenPort)})
	if err != nil {
		return nil, err
	}
	d.conn = conn
	if err := d.setSockopts(); err != nil {
		conn.Close()
		return nil, err
	}
	return d, nil
}

func (d *Device) setSockopts() error {
	rc, err := d.conn.SyscallConn()
	if err != nil {
		return err
	}
	pmtu := unix.IP_PMTUDISC_DONT
	if d.opt.PMTUDisc == "want" {
		pmtu = unix.IP_PMTUDISC_WANT
	}
	var serr error
	rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, pmtu)
		if d.opt.Batch {
			// Coalesced receive: the kernel may hand us several datagrams from one sender in
			// one buffer, all of the same size except the last (see udpLoopGRO).
			unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
		}
		// Bigger socket buffers absorb bursts while a goroutine is descheduled. The FORCE
		// variants ignore rmem_max and need CAP_NET_ADMIN; fall back silently without it.
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20) != nil {
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
		}
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 4<<20) != nil {
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 4<<20)
		}
	})
	return serr
}

func (d *Device) Port() int { return d.conn.LocalAddr().(*net.UDPAddr).Port }

func (d *Device) PublicKey() noise.PublicKey { return d.static.Public }

func (d *Device) Run() error {
	for i := 0; i < d.opt.Workers; i++ {
		go d.handshakeWorker()
	}
	go d.timerLoop()
	if d.opt.StatsPath != "" {
		go d.statsLoop()
	}
	errc := make(chan error, 2)
	if d.opt.Batch {
		go func() { errc <- d.tunLoopBatch() }()
		go func() { errc <- d.udpLoopGRO() }()
	} else {
		go func() { errc <- d.tunLoop() }()
		go func() { errc <- d.udpLoop() }()
	}
	return <-errc
}

func (d *Device) Close() {
	close(d.closed)
	d.conn.Close()
	d.tun.Close()
}

// noteSendError counts a failed UDP send and logs the first occurrence of each error.
func (d *Device) noteSendError(err error) {
	d.Stats.TxErrors.Add(1)
	if _, seen := d.sendErrSeen.LoadOrStore(err.Error(), true); !seen {
		d.logf("UDP send failed: %v (counted in tx_errors; logged once)", err)
	}
}

func (d *Device) logf(format string, a ...any) { d.opt.Log.Printf(format, a...) }
func (d *Device) debugf(format string, a ...any) {
	if d.opt.Verbose {
		d.opt.Log.Printf(format, a...)
	}
}

// ---- index table: the 32-bit IDs that let a receiver find the session without trial decryption ----

func (d *Device) newIndex(e indexEntry) uint32 {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	for {
		i := rand.Uint32()
		if _, used := d.indices[i]; !used && i != 0 {
			d.indices[i] = e
			return i
		}
	}
}

func (d *Device) setIndex(i uint32, e indexEntry) { d.idxMu.Lock(); d.indices[i] = e; d.idxMu.Unlock() }
func (d *Device) dropIndex(i uint32)              { d.idxMu.Lock(); delete(d.indices, i); d.idxMu.Unlock() }
func (d *Device) lookupIndex(i uint32) (indexEntry, bool) {
	d.idxMu.Lock()
	defer d.idxMu.Unlock()
	e, ok := d.indices[i]
	return e, ok
}

// ---- routing: cryptokey routing (whitepaper 2) ----

// peerFor returns the peer whose allowed IPs contain addr with the longest prefix.
// A linear scan: fine for the handful of peers this is built for.
func (d *Device) peerFor(addr netip.Addr) *Peer {
	var best *Peer
	bits := -1
	for _, p := range d.peers {
		for _, pfx := range p.allowed {
			if pfx.Bits() > bits && pfx.Contains(addr) {
				best, bits = p, pfx.Bits()
			}
		}
	}
	return best
}

// ipInfo returns an IP packet's destination, source and real length (padding stripped).
func ipInfo(pkt []byte) (dst, src netip.Addr, length int, ok bool) {
	if len(pkt) < 1 {
		return
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return
		}
		length = int(binary.BigEndian.Uint16(pkt[2:4]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
	case 6:
		if len(pkt) < 40 {
			return
		}
		length = 40 + int(binary.BigEndian.Uint16(pkt[4:6]))
		dst = netip.AddrFrom16([16]byte(pkt[24:40]))
		src = netip.AddrFrom16([16]byte(pkt[8:24]))
	default:
		return
	}
	return dst, src, length, length <= len(pkt)
}

// ---- TUN → UDP ----

func (d *Device) tunLoop() error {
	buf := make([]byte, 65535)
	out := make([]byte, 65535+noise.DataHeaderSize+noise.TagSize+16)
	for {
		n, err := d.tun.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return fmt.Errorf("tun read: %w", err)
		}
		dst, _, _, ok := ipInfo(buf[:n])
		if !ok {
			continue
		}
		p := d.peerFor(dst)
		if p == nil {
			continue // no route: the kernel would send ICMP unreachable; wireguard drops
		}
		p.send(buf[:n], out)
	}
}

// ---- UDP → TUN and handshake dispatch ----

func (d *Device) udpLoop() error {
	buf := make([]byte, 65535)
	for {
		n, src, err := d.conn.ReadFromUDPAddrPort(buf)
		d.Stats.RxSyscalls.Add(1)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("udp read: %w", err)
		}
		d.dispatch(buf[:n], src)
	}
}

func (d *Device) dispatch(msg []byte, src netip.AddrPort) {
	if len(msg) < 4 {
		return
	}
	switch binary.LittleEndian.Uint32(msg[:4]) {
	case noise.TypeData:
		if len(msg) >= noise.DataHeaderSize+noise.TagSize {
			d.receiveData(msg, src)
		}
	case noise.TypeInitiation, noise.TypeResponse, noise.TypeCookie:
		q := d.hsQueue
		if !d.opt.MACsInWorkers {
			var ok bool
			if q, ok = d.classify(msg, src); !ok {
				return
			}
		}
		select {
		case q <- rxHandshake{append([]byte(nil), msg...), src}:
		default:
			d.Stats.HsQueueDrop.Add(1)
		}
	}
}

// classify runs the cheap checks on a handshake message (size, mac1, and under load mac2:
// two keyed BLAKE2s, no syscall) and picks its queue:
//
//	hsQueue      worth a Diffie-Hellman: valid mac2, or we are not under load
//	cookieQueue  under load without a valid mac2: a worker answers with a cookie reply
//
// A flood without valid cookies can only fill cookieQueue, so a real client's retry
// (which carries mac2) always finds room. Two earlier designs failed under a ~300k/s flood
// (results/flood.md): checking macs after a single queue let the flood fill it and push out
// the retry; building cookie replies inline made this goroutine the bottleneck (~40k/s) and
// the socket buffer dropped the retry instead.
func (d *Device) classify(msg []byte, src netip.AddrPort) (chan rxHandshake, bool) {
	typ := binary.LittleEndian.Uint32(msg[:4])
	switch {
	case typ == noise.TypeCookie:
		return d.hsQueue, len(msg) == noise.CookieSize
	case typ == noise.TypeInitiation && len(msg) != noise.InitiationSize,
		typ == noise.TypeResponse && len(msg) != noise.ResponseSize:
		return nil, false
	}
	if typ == noise.TypeInitiation {
		d.Stats.HsInitRecv.Add(1)
	}
	if !d.checker.CheckMAC1(msg) {
		d.Stats.HsMAC1Fail.Add(1)
		return nil, false
	}
	now := time.Now()
	if d.underLoad(now) && !d.checker.CheckMAC2(msg, src, now) {
		return d.cookieQueue, true
	}
	return d.hsQueue, true
}

func (d *Device) underLoad(now time.Time) bool {
	switch d.opt.Cookies {
	case "off":
		return false
	case "always":
		return true
	}
	if len(d.hsQueue) >= handshakeQueueSize/8 || len(d.cookieQueue) >= handshakeQueueSize/8 {
		d.underLoadUntil.Store(now.Add(time.Second).UnixNano())
		return true
	}
	return now.UnixNano() < d.underLoadUntil.Load()
}

func (d *Device) handshakeWorker() {
	for {
		select {
		case <-d.closed:
			return
		case h := <-d.hsQueue:
			d.handleHandshake(h.msg, h.src)
		case h := <-d.cookieQueue:
			// Lower priority: drain any DH-worthy message first.
			select {
			case h2 := <-d.hsQueue:
				d.handleHandshake(h2.msg, h2.src)
			default:
			}
			now := time.Now()
			d.conn.WriteToUDPAddrPort(d.checker.CreateReply(h.msg, h.src, now), h.src)
			d.Stats.CookiesSent.Add(1)
		}
	}
}

func (d *Device) handleHandshake(msg []byte, src netip.AddrPort) {
	now := time.Now()
	typ := binary.LittleEndian.Uint32(msg[:4])
	if typ == noise.TypeCookie {
		if len(msg) == noise.CookieSize {
			d.receiveCookie(msg, now)
		}
		return
	}
	if (typ == noise.TypeInitiation && len(msg) != noise.InitiationSize) ||
		(typ == noise.TypeResponse && len(msg) != noise.ResponseSize) {
		return
	}
	if d.opt.MACsInWorkers { // otherwise classify already did this before queueing
		if typ == noise.TypeInitiation {
			d.Stats.HsInitRecv.Add(1)
		}
		if !d.checker.CheckMAC1(msg) {
			d.Stats.HsMAC1Fail.Add(1)
			return
		}
		if d.underLoad(now) && !d.checker.CheckMAC2(msg, src, now) {
			d.conn.WriteToUDPAddrPort(d.checker.CreateReply(msg, src, now), src)
			d.Stats.CookiesSent.Add(1)
			return
		}
	}
	if typ == noise.TypeInitiation {
		d.receiveInitiation(msg, src, now)
	} else {
		d.receiveResponse(msg, src, now)
	}
}

func (d *Device) receiveCookie(msg []byte, now time.Time) {
	e, ok := d.lookupIndex(binary.LittleEndian.Uint32(msg[4:8]))
	if !ok {
		return
	}
	if err := e.peer.cookies.ConsumeReply(msg, now); err == nil {
		d.Stats.CookiesRecv.Add(1)
		d.debugf("cookie received; next handshake message will carry mac2")
	}
}

func (d *Device) lookupPeerKeys(pub noise.PublicKey) *noise.PeerKeys {
	if p := d.byKey[pub]; p != nil {
		return p.keys
	}
	return nil
}

func (d *Device) receiveInitiation(msg []byte, src netip.AddrPort, now time.Time) {
	d.Stats.HsConsumed.Add(1)
	hs, pk, err := noise.ConsumeInitiation(d.static, msg, d.lookupPeerKeys)
	if err != nil {
		d.debugf("initiation from %v: %v", src, err)
		return
	}
	p := d.byKey[pk.Public]
	p.mu.Lock()
	// Replay: the timestamp must be newer than any accepted before. Flood: at most one
	// initiation per 20 ms per peer, even with fresh timestamps.
	if !noise.TimestampAfter(hs.Timestamp, p.lastTimestamp) || now.Sub(p.lastInitRecv) < initiationMinGap {
		p.mu.Unlock()
		d.debugf("initiation from %v: replayed or too frequent", src)
		return
	}
	p.lastTimestamp, p.lastInitRecv = hs.Timestamp, now
	resp := make([]byte, noise.ResponseSize)
	idx := d.newIndex(indexEntry{peer: p})
	keys, err := noise.CreateResponse(hs, p.keys, idx, resp)
	if err != nil {
		p.mu.Unlock()
		d.dropIndex(idx)
		return
	}
	kp := newKeypair(keys, false, now)
	d.setIndex(idx, indexEntry{peer: p, kp: kp})
	// The responder cannot send with the new keys until the initiator proves it has them
	// (by sending on them), so they wait in "next".
	if p.next != nil {
		d.dropIndex(p.next.localIndex)
	}
	p.next = kp
	p.endpoint = src
	p.mu.Unlock()
	p.cookies.AddMACs(resp, now)
	d.conn.WriteToUDPAddrPort(resp, src)
	d.Stats.Handshakes.Add(1)
	d.debugf("handshake with %v complete (responder), index %08x", src, idx)
}

func (d *Device) receiveResponse(msg []byte, src netip.AddrPort, now time.Time) {
	e, ok := d.lookupIndex(binary.LittleEndian.Uint32(msg[8:12]))
	if !ok || e.kp != nil {
		return
	}
	p := e.peer
	p.mu.Lock()
	if p.hs == nil || p.hs.LocalIndex != binary.LittleEndian.Uint32(msg[8:12]) {
		p.mu.Unlock()
		return
	}
	keys, err := noise.ConsumeResponse(p.hs, d.static, p.keys, msg)
	if err != nil {
		p.mu.Unlock()
		d.debugf("response from %v: %v", src, err)
		return
	}
	kp := newKeypair(keys, true, now)
	d.setIndex(kp.localIndex, indexEntry{peer: p, kp: kp})
	rtt := now.Sub(p.hsLastSent)
	attempts := p.hsAttempts
	p.installCurrent(kp)
	p.hs, p.hsStarted, p.hsAttempts = nil, time.Time{}, 0
	p.endpoint = src
	staged := p.staged
	p.staged = nil
	p.lastRecv = now
	p.mu.Unlock()
	d.Stats.Handshakes.Add(1)
	d.Stats.LastHandshakeRTTMicros.Store(rtt.Microseconds())
	d.logf("handshake with %v complete (initiator): %d µs after the last initiation, %d attempt(s)",
		src, rtt.Microseconds(), attempts)
	// Something must go out on the new keys so the responder can start using them.
	out := make([]byte, 65535+64)
	if len(staged) == 0 {
		p.send(nil, out)
	}
	for _, pkt := range staged {
		p.send(pkt, out)
	}
}

func (d *Device) receiveData(msg []byte, src netip.AddrPort) {
	e, ok := d.lookupIndex(binary.LittleEndian.Uint32(msg[4:8]))
	if !ok || e.kp == nil {
		return
	}
	kp, p := e.kp, e.peer
	now := time.Now()
	if now.Sub(kp.created) > RejectAfterTime {
		return
	}
	counter := binary.LittleEndian.Uint64(msg[8:16])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	plain, err := kp.recv.Open(msg[16:16], nonce[:], msg[16:], nil)
	if err != nil {
		d.Stats.RxAuthFail.Add(1)
		return
	}
	kp.replayMu.Lock()
	fresh := kp.replay.Check(counter)
	kp.replayMu.Unlock()
	if !fresh {
		d.Stats.RxReplay.Add(1)
		return
	}

	var staged [][]byte
	p.mu.Lock()
	if kp == p.next { // key confirmation: the initiator is using the new session
		p.installCurrent(kp)
		staged, p.staged = p.staged, nil
	}
	if p.endpoint != src {
		d.debugf("peer roamed: %v -> %v", p.endpoint, src)
		p.endpoint = src // roaming: the latest authenticated source wins
	}
	p.lastRecv = now
	p.sentUnanswered = time.Time{}
	rekey := false
	if len(plain) > 0 {
		if p.recvUnanswered.IsZero() {
			p.recvUnanswered = now
		}
		rekey = kp == p.current && kp.initiator &&
			now.Sub(kp.created) > RejectAfterTime-KeepaliveTimeout-RekeyTimeout
	}
	p.mu.Unlock()
	if len(staged) > 0 {
		out := make([]byte, 65535+64)
		for _, pkt := range staged {
			p.send(pkt, out)
		}
	}
	if rekey {
		p.initiate(now, false)
	}
	if len(plain) == 0 {
		return // keepalive
	}
	_, isrc, length, ok := ipInfo(plain)
	if !ok {
		return
	}
	// Cryptokey routing, receive side: the inner source must be one this peer may use.
	if d.peerFor(isrc) != p {
		d.Stats.RxBadSource.Add(1)
		return
	}
	d.Stats.RxPackets.Add(1)
	d.Stats.RxBytes.Add(uint64(length))
	d.tun.Write(plain[:length])
}

// ---- timers ----

func (d *Device) timerLoop() {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-d.closed:
			return
		case now := <-t.C:
			for _, p := range d.peers {
				p.tick(now)
			}
		}
	}
}

func (d *Device) statsLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.closed:
			return
		case <-t.C:
			d.WriteStats(d.opt.StatsPath)
		}
	}
}

func (d *Device) StatsMap() map[string]any {
	s := &d.Stats
	var eps []string
	for _, p := range d.peers {
		p.mu.Lock()
		eps = append(eps, p.endpoint.String())
		p.mu.Unlock()
	}
	return map[string]any{
		"endpoints": eps,
		"rx_packets": s.RxPackets.Load(), "tx_packets": s.TxPackets.Load(),
		"rx_bytes": s.RxBytes.Load(), "tx_bytes": s.TxBytes.Load(),
		"rx_auth_fail": s.RxAuthFail.Load(), "rx_replay": s.RxReplay.Load(), "rx_bad_source": s.RxBadSource.Load(),
		"hs_init_recv": s.HsInitRecv.Load(), "hs_mac1_fail": s.HsMAC1Fail.Load(), "hs_queue_drop": s.HsQueueDrop.Load(),
		"hs_consumed": s.HsConsumed.Load(), "cookies_sent": s.CookiesSent.Load(), "cookies_recv": s.CookiesRecv.Load(),
		"tx_errors": s.TxErrors.Load(), "tx_syscalls": s.TxSyscalls.Load(), "rx_syscalls": s.RxSyscalls.Load(),
		"handshakes": s.Handshakes.Load(), "last_handshake_rtt_us": s.LastHandshakeRTTMicros.Load(),
	}
}

func (d *Device) WriteStats(path string) {
	b, _ := json.Marshal(d.StatsMap())
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, path)
	}
}
