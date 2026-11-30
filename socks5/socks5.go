// Package socks5 is a SOCKS5 server (RFC 1928) with username/password authentication
// (RFC 1929) and the CONNECT command only.
//
//	client                                  server
//	05 nmethods methods...        ───▶
//	                              ◀───      05 method        (02 user/pass, 00 none, FF reject)
//	01 ulen user plen pass        ───▶      (RFC 1929, only if method 02)
//	                              ◀───      01 status        (00 ok)
//	05 cmd 00 atyp addr port      ───▶      cmd 01 CONNECT; atyp 01 IPv4, 03 name, 04 IPv6
//	                              ◀───      05 rep 00 atyp bound-addr bound-port
//	... bytes relayed both ways ...
//
// With Interface set, outgoing connections are bound to that device (SO_BINDTODEVICE), so
// traffic can only leave through the tunnel: if the tunnel is down the CONNECT fails
// instead of falling back to the normal route.
package socks5

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	repSucceeded       = 0x00
	repGeneralFailure  = 0x01
	repNotAllowed      = 0x02
	repNetUnreachable  = 0x03
	repHostUnreachable = 0x04
	repRefused         = 0x05
	repTTLExpired      = 0x06
	repCmdUnsupported  = 0x07
	repAtypUnsupported = 0x08
)

type Server struct {
	User, Pass       string // empty User: no authentication
	Interface        string // bind outgoing connections to this device
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	Log              *log.Logger

	Accepted, Connected, AuthFailed, DialFailed atomic.Uint64
}

func (s *Server) Serve(l net.Listener) error {
	if s.HandshakeTimeout == 0 {
		s.HandshakeTimeout = 10 * time.Second
	}
	if s.DialTimeout == 0 {
		s.DialTimeout = 10 * time.Second
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		s.Accepted.Add(1)
		go s.handle(c)
	}
}

func (s *Server) logf(f string, a ...any) {
	if s.Log != nil {
		s.Log.Printf(f, a...)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(s.HandshakeTimeout))
	target, err := s.negotiate(c)
	if err != nil {
		s.logf("%v: %v", c.RemoteAddr(), err)
		return
	}
	up, err := s.dial(target)
	if err != nil {
		s.DialFailed.Add(1)
		s.logf("%v: connect %s: %v", c.RemoteAddr(), target, err)
		reply(c, dialErrorCode(err), nil)
		return
	}
	defer up.Close()
	s.Connected.Add(1)
	if err := reply(c, repSucceeded, up.LocalAddr().(*net.TCPAddr)); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	relay(c.(*net.TCPConn), up.(*net.TCPConn))
}

// negotiate runs method selection, authentication and the request; returns "host:port".
func (s *Server) negotiate(c net.Conn) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != 5 {
		return "", errors.New("not SOCKS5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	want := byte(0x00)
	if s.User != "" {
		want = 0x02
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == want
	}
	if !offered {
		c.Write([]byte{5, 0xFF})
		s.AuthFailed.Add(1)
		return "", errors.New("no acceptable authentication method")
	}
	c.Write([]byte{5, want})
	if want == 0x02 {
		if err := s.authenticate(c); err != nil {
			s.AuthFailed.Add(1)
			return "", err
		}
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[0] != 5 {
		return "", errors.New("bad request version")
	}
	var host string
	switch req[3] {
	case 0x01:
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", err
		}
		host = netip.AddrFrom4(a).String()
	case 0x04:
		var a [16]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return "", err
		}
		host = netip.AddrFrom16(a).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return "", err
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		reply(c, repAtypUnsupported, nil)
		return "", errors.New("address type not supported")
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return "", err
	}
	if req[1] != 0x01 { // only CONNECT; BIND (02) and UDP ASSOCIATE (03) are refused
		reply(c, repCmdUnsupported, nil)
		return "", errors.New("command not supported: " + strconv.Itoa(int(req[1])))
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

func (s *Server) authenticate(c net.Conn) error {
	var v [2]byte
	if _, err := io.ReadFull(c, v[:]); err != nil {
		return err
	}
	if v[0] != 1 {
		return errors.New("bad auth version")
	}
	user := make([]byte, v[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	var pl [1]byte
	if _, err := io.ReadFull(c, pl[:]); err != nil {
		return err
	}
	pass := make([]byte, pl[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	okU := subtle.ConstantTimeCompare(user, []byte(s.User))
	okP := subtle.ConstantTimeCompare(pass, []byte(s.Pass))
	if okU&okP != 1 {
		c.Write([]byte{1, 1})
		return errors.New("bad credentials")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

func (s *Server) dial(target string) (net.Conn, error) {
	d := net.Dialer{Timeout: s.DialTimeout}
	if s.Interface != "" {
		iface := s.Interface
		d.Control = func(network, address string, rc syscall.RawConn) error {
			var serr error
			rc.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), iface) })
			return serr
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.DialTimeout)
	defer cancel()
	return d.DialContext(ctx, "tcp", target)
}

func reply(c net.Conn, code byte, bound *net.TCPAddr) error {
	b := []byte{5, code, 0}
	if bound != nil && bound.IP.To4() == nil {
		b = append(b, 0x04)
		b = append(b, bound.IP.To16()...)
	} else {
		b = append(b, 0x01)
		if bound != nil {
			b = append(b, bound.IP.To4()...)
		} else {
			b = append(b, 0, 0, 0, 0)
		}
	}
	port := 0
	if bound != nil {
		port = bound.Port
	}
	b = binary.BigEndian.AppendUint16(b, uint16(port))
	_, err := c.Write(b)
	return err
}

func dialErrorCode(err error) byte {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return repHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		return repRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return repNetUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return repHostUnreachable
	case errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return repNotAllowed
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return repTTLExpired
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return repTTLExpired
	}
	return repGeneralFailure
}

// relay copies both ways and half-closes, so a client that shuts down its write side
// (HTTP/1.0, `nc -N`) still gets the rest of the response.
func relay(a, b *net.TCPConn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src *net.TCPConn) {
		io.Copy(dst, src)
		dst.CloseWrite()
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}
