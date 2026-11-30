// nsocks: SOCKS5 server whose outgoing connections go through the tunnel.
//
//	nsocks -listen 127.0.0.1:1080 -user alice -pass secret -iface wgc
package main

import (
	"flag"
	"log"
	"net"
	"os"

	"github.com/Other-Now/nano-wg/socks5"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:1080", "listen address")
	user := flag.String("user", "", "username (empty: no authentication)")
	pass := flag.String("pass", "", "password (or $NSOCKS_PASS)")
	iface := flag.String("iface", "", "bind outgoing connections to this interface (fail closed if it is down)")
	quiet := flag.Bool("q", false, "no per-connection log")
	flag.Parse()
	if *pass == "" {
		*pass = os.Getenv("NSOCKS_PASS")
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	s := &socks5.Server{User: *user, Pass: *pass, Interface: *iface}
	if !*quiet {
		s.Log = log.New(os.Stderr, "nsocks: ", log.Lmicroseconds)
	}
	log.Printf("nsocks listening on %s (auth: %v, egress interface: %q)", l.Addr(), *user != "", *iface)
	log.Fatal(s.Serve(l))
}
