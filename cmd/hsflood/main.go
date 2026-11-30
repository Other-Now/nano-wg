// hsflood sends handshake initiations as fast as it can, to measure what a flood costs a
// responder with and without cookies.
//
// Each initiation has a valid mac1 (anyone who knows the responder's public key can make
// one) and a random static key the responder does not know. Without cookies the responder
// must do a Diffie-Hellman to decrypt the static key before it can tell; with cookies,
// once it considers itself under load it answers with a cookie reply instead. The flooder
// ignores the replies, which is what an attacker spoofing source addresses would see.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Other-Now/nano-wg/config"
	"github.com/Other-Now/nano-wg/noise"
)

func main() {
	target := flag.String("target", "", "responder host:port")
	pubS := flag.String("pub", "", "responder public key (base64)")
	dur := flag.Duration("d", 10*time.Second, "duration")
	distinct := flag.Int("n", 512, "distinct pre-built initiations to cycle through")
	senders := flag.Int("senders", 2, "sending goroutines")
	pps := flag.Int("pps", 0, "target packets per second in total (0 = as fast as possible)")
	flag.Parse()
	k, err := config.ParseKey(*pubS)
	if err != nil || *target == "" {
		log.Fatal("need -target and -pub")
	}
	pub := noise.PublicKey(k)
	gen := noise.NewCookieGenerator(pub)
	now := time.Now()
	msgs := make([][]byte, *distinct)
	for i := range msgs {
		priv, _ := noise.NewPrivateKey()
		s := noise.NewStatic(priv)
		pk, err := noise.NewPeerKeys(s, pub, noise.PSK{})
		if err != nil {
			log.Fatal(err)
		}
		m := make([]byte, noise.InitiationSize)
		if _, err := noise.CreateInitiation(s, pk, uint32(i+1), now, m); err != nil {
			log.Fatal(err)
		}
		gen.AddMACs(m, now)
		msgs[i] = m
	}
	var sent atomic.Uint64
	deadline := time.Now().Add(*dur)
	var wg sync.WaitGroup
	for g := 0; g < *senders; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			c, err := net.Dial("udp4", *target)
			if err != nil {
				log.Fatal(err)
			}
			var tick *time.Ticker
			batch := 1
			if *pps > 0 {
				per := *pps / *senders
				batch = max(1, per/1000) // send in 1 ms batches
				tick = time.NewTicker(time.Millisecond)
				defer tick.Stop()
			}
			for i := g; time.Now().Before(deadline); {
				if tick != nil {
					<-tick.C
				}
				for b := 0; b < batch; b++ {
					c.Write(msgs[i%len(msgs)]) // ECONNREFUSED from ICMP is ignored
					i += *senders
					sent.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	fmt.Printf("sent %d initiations in %v (%.0f/s)\n", sent.Load(), *dur, float64(sent.Load())/dur.Seconds())
}
