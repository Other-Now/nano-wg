// Package tun opens a Linux TUN device: a network interface whose packets go to a file
// descriptor instead of a driver. Each read returns one IP packet the kernel routed to the
// interface; each write injects one IP packet as if it had arrived on it.
package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type Device struct {
	f    *os.File
	Name string
}

// Open creates (or attaches to) the interface. IFF_NO_PI: no 4-byte packet-info header,
// so reads and writes are bare IP packets. Address, MTU and "up" are set with ip(8) by the
// caller, as with wireguard-go.
func Open(name string) (*Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var ifr [unix.IFNAMSIZ + 64]byte
	copy(ifr[:unix.IFNAMSIZ-1], name)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, e)
	}
	// Non-blocking so the Go runtime poller parks the goroutine instead of a thread.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	n := 0
	for n < unix.IFNAMSIZ && ifr[n] != 0 {
		n++
	}
	return &Device{f: os.NewFile(uintptr(fd), "tun"), Name: string(ifr[:n])}, nil
}

func (d *Device) Read(b []byte) (int, error)  { return d.f.Read(b) }
func (d *Device) Write(b []byte) (int, error) { return d.f.Write(b) }
func (d *Device) Close() error                { return d.f.Close() }

// SyscallConn gives raw fd access through the runtime poller (for draining the queue
// with non-blocking reads).
func (d *Device) SyscallConn() (syscall.RawConn, error) { return d.f.SyscallConn() }
