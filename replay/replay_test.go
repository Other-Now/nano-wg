package replay

import (
	"math/rand"
	"testing"
)

func TestBasic(t *testing.T) {
	var w Window
	steps := []struct {
		c  uint64
		ok bool
	}{
		{0, true}, {0, false}, {1, true}, {3, true}, {2, true}, {2, false},
		{5000, true}, {5000 - WindowSize, true}, {5000 - WindowSize - 1, false},
		{4999, true}, {4999, false}, {3, false}, {RejectAfterMessages, false},
	}
	for i, s := range steps {
		if got := w.Check(s.c); got != s.ok {
			t.Fatalf("step %d: Check(%d) = %v, want %v", i, s.c, got, s.ok)
		}
	}
}

// Against a map-based model: any shuffled stream within a window, with duplicates.
func TestAgainstModel(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var w Window
	seen := map[uint64]bool{}
	var last uint64
	first := true
	for i := 0; i < 200000; i++ {
		var c uint64
		if r.Intn(4) == 0 && last > 0 {
			c = last - uint64(r.Intn(WindowSize+200)) // includes too-old ones
			if c > last {
				c = 0
			}
		} else {
			c = last + uint64(r.Intn(300))
		}
		want := !seen[c] && (first || c > last || last-c <= WindowSize)
		got := w.Check(c)
		if got != want {
			t.Fatalf("i=%d c=%d last=%d: got %v want %v", i, c, last, got, want)
		}
		if got {
			seen[c] = true
			if first || c > last {
				last = c
			}
			first = false
		}
	}
}
