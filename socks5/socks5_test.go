package socks5

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func start(t *testing.T, s *Server) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.Serve(l)
	return l.Addr().String()
}

func echoServer(t *testing.T) *net.TCPAddr {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr)
}

func dial(t *testing.T, addr string) net.Conn {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func read(t *testing.T, c net.Conn, n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func connectReq(cmd byte, ip net.IP, port int) []byte {
	b := []byte{5, cmd, 0, 1}
	b = append(b, ip.To4()...)
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func TestConnectWithAuth(t *testing.T) {
	echo := echoServer(t)
	addr := start(t, &Server{User: "alice", Pass: "s3cret"})
	c := dial(t, addr)
	c.Write([]byte{5, 2, 0, 2}) // offers none and user/pass
	if got := read(t, c, 2); !bytes.Equal(got, []byte{5, 2}) {
		t.Fatalf("method %x", got)
	}
	c.Write(append(append([]byte{1, 5}, "alice"...), append([]byte{6}, "s3cret"...)...))
	if got := read(t, c, 2); !bytes.Equal(got, []byte{1, 0}) {
		t.Fatalf("auth %x", got)
	}
	c.Write(connectReq(1, echo.IP, echo.Port))
	rep := read(t, c, 10)
	if rep[1] != repSucceeded || rep[3] != 1 {
		t.Fatalf("reply %x", rep)
	}
	c.Write([]byte("hello through socks"))
	if got := read(t, c, 19); string(got) != "hello through socks" {
		t.Fatalf("echo %q", got)
	}
}

func TestDomainName(t *testing.T) {
	echo := echoServer(t)
	addr := start(t, &Server{})
	c := dial(t, addr)
	c.Write([]byte{5, 1, 0})
	read(t, c, 2)
	req := append([]byte{5, 1, 0, 3, 9}, "localhost"...)
	req = binary.BigEndian.AppendUint16(req, uint16(echo.Port))
	c.Write(req)
	if rep := read(t, c, 4); rep[1] != repSucceeded {
		t.Fatalf("reply %x", rep)
	}
}

func TestWrongPassword(t *testing.T) {
	s := &Server{User: "alice", Pass: "s3cret"}
	c := dial(t, start(t, s))
	c.Write([]byte{5, 1, 2})
	read(t, c, 2)
	c.Write(append(append([]byte{1, 5}, "alice"...), append([]byte{5}, "wrong"...)...))
	if got := read(t, c, 2); got[1] == 0 {
		t.Fatal("wrong password accepted")
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection still open")
	}
}

func TestNoAuthOfferedWhenRequired(t *testing.T) {
	c := dial(t, start(t, &Server{User: "alice", Pass: "x"}))
	c.Write([]byte{5, 1, 0})
	if got := read(t, c, 2); !bytes.Equal(got, []byte{5, 0xFF}) {
		t.Fatalf("got %x, want 05 ff", got)
	}
}

func TestUnsupportedCommandAndRefused(t *testing.T) {
	addr := start(t, &Server{})
	c := dial(t, addr)
	c.Write([]byte{5, 1, 0})
	read(t, c, 2)
	c.Write(connectReq(2, net.IPv4(127, 0, 0, 1), 1)) // BIND
	if rep := read(t, c, 10); rep[1] != repCmdUnsupported {
		t.Fatalf("BIND: %x", rep)
	}

	// A port nothing listens on: connection refused.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	c2 := dial(t, addr)
	c2.Write([]byte{5, 1, 0})
	read(t, c2, 2)
	c2.Write(connectReq(1, net.IPv4(127, 0, 0, 1), port))
	if rep := read(t, c2, 10); rep[1] != repRefused {
		t.Fatalf("refused: %x", rep)
	}
}

func TestHalfClose(t *testing.T) {
	// Upstream that reads until EOF, then answers: needs the relay to pass the client's FIN.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c)
		c.Write([]byte("got " + string(b)))
		c.Close()
	}()
	up := l.Addr().(*net.TCPAddr)
	c := dial(t, start(t, &Server{}))
	c.Write([]byte{5, 1, 0})
	read(t, c, 2)
	c.Write(connectReq(1, up.IP, up.Port))
	read(t, c, 10)
	c.Write([]byte("abc"))
	c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(c)
	if string(got) != "got abc" {
		t.Fatalf("got %q", got)
	}
}
