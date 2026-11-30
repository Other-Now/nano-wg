// Package config parses the subset of the wg(8) configuration format nano-wg uses. The same
// file works with `wg setconf` on a kernel WireGuard interface, which is how the interop
// tests configure both sides identically.
package config

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Other-Now/nano-wg/noise"
)

type Peer struct {
	PublicKey           noise.PublicKey
	PSK                 noise.PSK
	AllowedIPs          []netip.Prefix
	Endpoint            netip.AddrPort // zero: unknown until the peer contacts us
	PersistentKeepalive time.Duration
}

type Config struct {
	PrivateKey noise.PrivateKey
	ListenPort uint16
	Peers      []Peer
}

func ParseKey(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("bad key %q", s)
	}
	copy(k[:], b)
	return k, nil
}

func KeyString(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

func Parse(r io.Reader) (*Config, error) {
	c := &Config{}
	section := ""
	var peer *Peer
	sc := bufio.NewScanner(r)
	for ln := 1; sc.Scan(); ln++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			if section == "peer" {
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", ln)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch {
		case section == "interface" && k == "privatekey":
			c.PrivateKey, err = ParseKey(v)
		case section == "interface" && k == "listenport":
			var p uint64
			p, err = strconv.ParseUint(v, 10, 16)
			c.ListenPort = uint16(p)
		case section == "peer" && k == "publickey":
			peer.PublicKey, err = ParseKey(v)
		case section == "peer" && k == "presharedkey":
			peer.PSK, err = ParseKey(v)
		case section == "peer" && k == "allowedips":
			for _, s := range strings.Split(v, ",") {
				var p netip.Prefix
				if p, err = netip.ParsePrefix(strings.TrimSpace(s)); err != nil {
					break
				}
				peer.AllowedIPs = append(peer.AllowedIPs, p.Masked())
			}
		case section == "peer" && k == "endpoint":
			peer.Endpoint, err = netip.ParseAddrPort(v)
		case section == "peer" && k == "persistentkeepalive":
			var s uint64
			s, err = strconv.ParseUint(v, 10, 16)
			peer.PersistentKeepalive = time.Duration(s) * time.Second
		default:
			err = fmt.Errorf("unknown key %q in [%s]", k, section)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", ln, err)
		}
	}
	return c, sc.Err()
}
