package device

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Batched data path. Profiling the one-packet-per-syscall path showed ~80% of CPU in
// syscalls and ~7% in ChaCha20-Poly1305: each sendto pushed one 1452-byte datagram
// through the whole stack (veth, the router's forwarding, the receiver's UDP socket).
//
// Send: after one blocking TUN read, drain whatever else is queued (non-blocking, up to 64
// packets), encrypt them in order, and send each run of equal-sized datagrams to the same
// endpoint with ONE sendmsg carrying UDP_SEGMENT. The kernel keeps the run as a single GSO
// packet through veth and forwarding and splits it as late as possible.
//
// Receive: with UDP_GRO set, the socket returns such a run as one buffer plus a cmsg with
// the segment size; we split it and process each datagram as usual.
//
// Neither changes the wire format: every datagram is an ordinary WireGuard message.

const (
	maxBatch   = 64
	maxRunSize = 60000 // keep a GSO run under the 64 KiB datagram limit
)

var gsoBroken atomic.Bool // set if the kernel rejects UDP_SEGMENT; we fall back to sendto

func (d *Device) tunLoopBatch() error {
	rc, err := d.tun.SyscallConn()
	if err != nil {
		return err
	}
	bufs := make([][]byte, maxBatch)
	for i := range bufs {
		bufs[i] = make([]byte, 65535)
	}
	sizes := make([]int, maxBatch)
	out := make([]byte, maxRunSize+65535+64)
	for {
		count := 0
		var rerr error
		err := rc.Read(func(fd uintptr) bool {
			for count < maxBatch {
				n, err := unix.Read(int(fd), bufs[count])
				if err == unix.EAGAIN || err == unix.EINTR {
					break
				}
				if err != nil {
					rerr = err
					return true
				}
				sizes[count] = n
				count++
			}
			return count > 0 // false: nothing queued, park until readable
		})
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		if rerr != nil {
			return rerr
		}
		d.sendBatch(bufs[:count], sizes[:count], out)
	}
}

// run is a sequence of sealed datagrams in out[0:n] for one endpoint: all seg bytes long
// except possibly the last, which is what UDP_SEGMENT requires.
type run struct {
	ep     netip.AddrPort
	seg, n int
	count  int
	closed bool // last datagram was shorter than seg: nothing may follow
}

func (d *Device) sendBatch(pkts [][]byte, sizes []int, out []byte) {
	var cur run
	for i, b := range pkts {
		pkt := b[:sizes[i]]
		dst, _, _, ok := ipInfo(pkt)
		if !ok {
			continue
		}
		p := d.peerFor(dst)
		if p == nil {
			continue
		}
		if cur.n+len(pkt)+64 > len(out) {
			d.flushRun(&cur, out)
		}
		n, ep, ok := p.seal(pkt, out[cur.n:])
		if !ok {
			continue
		}
		d.Stats.TxPackets.Add(1)
		d.Stats.TxBytes.Add(uint64(len(pkt)))
		fits := cur.count > 0 && ep == cur.ep && !cur.closed && n <= cur.seg &&
			cur.count < maxBatch && cur.n+n <= maxRunSize
		if cur.count > 0 && !fits {
			start := cur.n
			d.flushRun(&cur, out)
			copy(out[:n], out[start:start+n])
		}
		if cur.count == 0 {
			cur = run{ep: ep, seg: n}
		}
		cur.n += n
		cur.count++
		cur.closed = n < cur.seg
	}
	d.flushRun(&cur, out)
}

func (d *Device) flushRun(r *run, out []byte) {
	defer func() { *r = run{} }()
	if r.count == 0 {
		return
	}
	buf := out[:r.n]
	if r.count == 1 || gsoBroken.Load() {
		d.Stats.TxSyscalls.Add(uint64(r.count))
		for off := 0; off < r.n; off += r.seg {
			d.conn.WriteToUDPAddrPort(buf[off:min(off+r.seg, r.n)], r.ep)
		}
		return
	}
	d.Stats.TxSyscalls.Add(1)
	if err := d.sendGSO(buf, r.ep, r.seg); err != nil {
		d.noteSendError(err)
		// EMSGSIZE: the kernel has cached a path MTU (from ICMP frag-needed) smaller than one
		// segment, and a GSO send is never fragmented. Without this fallback every batched
		// send to that endpoint failed and TCP stopped dead (results/mtu.md). One datagram
		// per syscall lets the kernel fragment them.
		if errors.Is(err, unix.EMSGSIZE) && !d.opt.NoEMSGSIZEFallback {
			for off := 0; off < r.n; off += r.seg {
				d.conn.WriteToUDPAddrPort(buf[off:min(off+r.seg, r.n)], r.ep)
			}
			return
		}
		if errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) {
			d.logf("UDP GSO rejected (%v); falling back to one datagram per syscall", err)
			gsoBroken.Store(true)
			for off := 0; off < r.n; off += r.seg {
				d.conn.WriteToUDPAddrPort(buf[off:min(off+r.seg, r.n)], r.ep)
			}
		}
	}
}

func (d *Device) sendGSO(buf []byte, ep netip.AddrPort, seg int) error {
	rc, err := d.conn.SyscallConn()
	if err != nil {
		return err
	}
	oob := make([]byte, unix.CmsgSpace(2))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level, h.Type = unix.SOL_UDP, unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], uint16(seg))
	sa := &unix.SockaddrInet4{Port: int(ep.Port()), Addr: ep.Addr().Unmap().As4()}
	var serr error
	err = rc.Write(func(fd uintptr) bool {
		_, serr = unix.SendmsgN(int(fd), buf, oob, sa, 0)
		return serr != unix.EAGAIN
	})
	if err != nil {
		return err
	}
	return serr
}

// udpLoopGRO receives with recvmmsg (up to rxBatch datagrams or GRO runs per syscall).
// Under a handshake flood this loop is the first thing that has to keep up: whatever it does
// not read in time, the kernel drops at the socket buffer, legitimate packets included.
func (d *Device) udpLoopGRO() error {
	const rxBatch = 32
	pc := ipv4.NewPacketConn(d.conn)
	msgs := make([]ipv4.Message, rxBatch)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 65535)}
		msgs[i].OOB = make([]byte, 64)
	}
	for {
		n, err := pc.ReadBatch(msgs, 0)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return nil
			}
			continue
		}
		d.Stats.RxSyscalls.Add(1)
		for i := 0; i < n; i++ {
			m := &msgs[i]
			ua, ok := m.Addr.(*net.UDPAddr)
			if !ok {
				continue
			}
			src := ua.AddrPort()
			src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
			buf := m.Buffers[0][:m.N]
			seg := groSegment(m.OOB[:m.NN], m.N)
			for off := 0; off < m.N; off += seg {
				d.dispatch(buf[off:min(off+seg, m.N)], src)
			}
		}
	}
}

// groSegment returns the segment size from a UDP_GRO cmsg, or n if the buffer is one datagram.
func groSegment(oob []byte, n int) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return n
	}
	for _, m := range msgs {
		if m.Header.Level == unix.SOL_UDP && m.Header.Type == unix.UDP_GRO && len(m.Data) >= 2 {
			seg := int(binary.NativeEndian.Uint16(m.Data))
			if len(m.Data) >= 4 {
				seg = int(binary.NativeEndian.Uint32(m.Data))
			}
			if seg > 0 {
				return seg
			}
		}
	}
	return n
}
