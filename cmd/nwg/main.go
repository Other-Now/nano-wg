// nwg: a user-space WireGuard endpoint.
//
//	nwg genkey                     print a new private key (base64)
//	nwg pubkey < private           print the public key
//	nwg up -i IFACE -c FILE [...]  create the TUN interface and run (address/MTU via ip(8))
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime/pprof"
	"strings"
	"syscall"

	"github.com/Other-Now/nano-wg/config"
	"github.com/Other-Now/nano-wg/device"
	"github.com/Other-Now/nano-wg/noise"
	"github.com/Other-Now/nano-wg/tun"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "genkey":
		k, err := noise.NewPrivateKey()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(config.KeyString(k))
	case "pubkey":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		k, err := config.ParseKey(strings.TrimSpace(line))
		if err != nil {
			log.Fatal(err)
		}
		priv := noise.PrivateKey(k)
		fmt.Println(config.KeyString(priv.Public()))
	case "up":
		up(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: nwg genkey | nwg pubkey < key | nwg up -i IFACE -c CONFIG [-cookies auto|off|always] [-pmtu dont|want] [-stats FILE] [-v]")
	os.Exit(2)
}

func up(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	iface := fs.String("i", "nwg0", "interface name")
	cfgPath := fs.String("c", "", "wg(8)-format config file")
	cookies := fs.String("cookies", "auto", "cookie replies: auto (under load), off, always")
	pmtu := fs.String("pmtu", "dont", "outer IPv4 DF bit: dont (never set, as kernel WireGuard) or want (Linux UDP default)")
	stats := fs.String("stats", "", "write JSON counters to this file every second")
	workers := fs.Int("workers", 0, "handshake workers (0 = number of CPUs)")
	verbose := fs.Bool("v", false, "log every handshake event")
	batch := fs.Bool("batch", true, "batch sends with UDP GSO and receives with UDP GRO (false: one syscall per packet)")
	macsInWorkers := fs.Bool("macs-in-workers", false, "check mac1/mac2 after queueing (the first design; for the flood benchmark)")
	noEmsg := fs.Bool("no-emsgsize-fallback", false, "drop a GSO run the kernel rejects with EMSGSIZE (the first version; for the MTU benchmark)")
	cpuprofile := fs.String("cpuprofile", "", "write a CPU profile here until shutdown")
	fs.Parse(args)
	if *cpuprofile != "" {
		pf, err := os.Create(*cpuprofile)
		if err != nil {
			log.Fatal(err)
		}
		pprof.StartCPUProfile(pf)
		defer pprof.StopCPUProfile()
	}
	if *cfgPath == "" {
		usage()
	}
	f, err := os.Open(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := config.Parse(f)
	f.Close()
	if err != nil {
		log.Fatalf("%s: %v", *cfgPath, err)
	}
	t, err := tun.Open(*iface)
	if err != nil {
		log.Fatal(err)
	}
	logger := log.New(os.Stderr, "nwg: ", log.Lmicroseconds)
	d, err := device.New(t, cfg, device.Options{Cookies: *cookies, PMTUDisc: *pmtu, StatsPath: *stats,
		Workers: *workers, Batch: *batch, MACsInWorkers: *macsInWorkers, NoEMSGSIZEFallback: *noEmsg, Log: logger, Verbose: *verbose})
	if err != nil {
		log.Fatal(err)
	}
	logger.Printf("%s up, listening on udp/%d, %d peer(s)", t.Name, d.Port(), len(cfg.Peers))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		if *stats != "" {
			d.WriteStats(*stats)
		}
		d.Close()
	}()
	if err := d.Run(); err != nil {
		logger.Print(err)
	}
}
