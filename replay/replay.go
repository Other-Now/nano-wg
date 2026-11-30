// Package replay is the receive-side counter check for transport data (RFC 6479 style).
//
// Every data packet carries a 64-bit counter used as the AEAD nonce. UDP reorders, so the
// receiver cannot demand counter == last+1; it accepts anything newer than the highest
// counter seen, and anything inside a window behind it that it has not seen yet. The window
// is a ring of 64-bit blocks; advancing clears whole blocks instead of shifting bits.
//
// Check must only be called after the packet has been authenticated, otherwise an attacker
// could advance the window with forged counters and make real packets look old.
package replay

const (
	blockBits  = 64
	ringBlocks = 32                        // 2048 bits of state
	WindowSize = (ringBlocks - 1) * blockBits // 1984 counters behind the newest are tracked
	// RejectAfterMessages: a key must never be used past this (whitepaper 6.1).
	RejectAfterMessages = ^uint64(0) - (1 << 13)
)

type Window struct {
	last uint64
	ring [ringBlocks]uint64
}

func (w *Window) Reset() { *w = Window{} }

// Check returns true and records the counter if it has not been seen and is not too old.
func (w *Window) Check(counter uint64) bool {
	if counter >= RejectAfterMessages {
		return false
	}
	block := counter / blockBits
	if counter > w.last {
		cur := w.last / blockBits
		diff := block - cur
		if diff > ringBlocks {
			diff = ringBlocks
		}
		for i := uint64(1); i <= diff; i++ {
			w.ring[(cur+i)%ringBlocks] = 0
		}
		w.last = counter
	} else if w.last-counter > WindowSize {
		return false
	}
	idx := block % ringBlocks
	bit := uint64(1) << (counter % blockBits)
	if w.ring[idx]&bit != 0 {
		return false
	}
	w.ring[idx] |= bit
	return true
}
