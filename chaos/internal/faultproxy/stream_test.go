package faultproxy

import (
	"bytes"
	"cmp"
	"math/rand/v2"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// With one stream per worker, the same seed makes the same decisions for each
// worker however the workers interleave or connect. (The accept-order keyed
// generator did not: which worker got which generator depended on who
// connected first.)
func TestSameSeedReplaysAMultiConnectionRun(t *testing.T) {
	run := func(jitter uint64, reverse bool) []Event {
		b := newBackend(t)
		f := Faults{Drop: 0.2, Dup: 0.2, Reorder: 0.2, Fragment: 0.3, Delay: 0.2, MaxDelay: time.Millisecond}
		p := start(t, b, Config{Seed: 99, ToServer: f, ToClient: f})
		addrs := map[int]string{}
		for _, s := range []int{1, 2, 3} {
			a, err := p.AddrFor(s)
			if err != nil {
				t.Fatal(err)
			}
			addrs[s] = a
		}
		order := []int{1, 2, 3}
		if reverse {
			order = []int{3, 2, 1}
		}
		var wg sync.WaitGroup
		for _, s := range order {
			c, err := net.Dial("tcp", addrs[s])
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := rand.New(rand.NewPCG(jitter, uint64(s)))
				for i := 0; i < 40; i++ {
					_, _ = c.Write(frame([]byte{byte(s), byte(i), 1, 2, 3}))
					time.Sleep(time.Duration(r.IntN(400)) * time.Microsecond)
				}
			}()
		}
		wg.Wait()
		time.Sleep(300 * time.Millisecond)
		p.Quiesce()
		ev := p.Events()
		slices.SortFunc(ev, func(a, b Event) int {
			return cmp.Or(cmp.Compare(a.Conn, b.Conn), cmp.Compare(a.Dir, b.Dir),
				cmp.Compare(a.Record, b.Record), cmp.Compare(a.Kind, b.Kind))
		})
		return ev
	}
	a, b := run(1, false), run(2, true)
	if len(a) == 0 {
		t.Fatal("no events")
	}
	if !slices.Equal(a, b) {
		t.Fatalf("same seed, different decisions: %d vs %d events\n%v\n%v", len(a), len(b), a, b)
	}
}

func TestAddrForRefusesBadStreamsAndAClosedProxy(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{Seed: 1})
	if _, err := p.AddrFor(0); err == nil {
		t.Fatal("stream 0 accepted")
	}
	p.Close()
	if _, err := p.AddrFor(1); err == nil {
		t.Fatal("AddrFor on a closed proxy succeeded")
	}
}

// A duplicate of a fragmented record is fragmented too: the copy must exercise
// the server's reassembly like the original.
func TestDuplicateOfAFragmentedRecordIsFragmented(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const records = 30
	frags := make(chan []int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			frags <- nil
			return
		}
		defer c.Close()
		per := make([]int, 2*records)
		for r := range per {
			for final := false; !final; per[r]++ {
				if _, final, err = readFragment(c, nil); err != nil {
					frags <- nil
					return
				}
			}
		}
		frags <- per
	}()
	p, err := Start(ln.Addr().String(), Config{Seed: 5, ToServer: Faults{Dup: 1, Fragment: 1, MaxDelay: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := dial(t, p)
	payload := bytes.Repeat([]byte{9}, 1000)
	for i := 0; i < records; i++ {
		if _, err := c.Write(frame(payload)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case per := <-frags:
		// A copy sent whole would be a record of ONE fragment; with 30 copies
		// among the 60 records, a correct proxy has far fewer than 30 of them.
		single := 0
		for _, n := range per {
			if n == 1 {
				single++
			}
		}
		if per == nil || single >= records/2 {
			t.Fatalf("%d of %d records arrived whole (%v): a copy of a fragmented record must be fragmented", single, len(per), per)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the backend never saw both records")
	}
	p.Quiesce()
	if n := p.Counts()["dup"]; n != records {
		t.Fatalf("dup fired %d times, want %d", n, records)
	}
}

// Close joins the pump goroutines and cuts pending delays short: nothing the
// proxy started is left running.
func TestCloseJoinsEveryGoroutine(t *testing.T) {
	b := newBackend(t)
	before := runtime.NumGoroutine()
	p, err := Start(b.ln.Addr().String(), Config{Seed: 3,
		ToServer: Faults{Delay: 1, Dup: 1, Reorder: 1, MaxDelay: time.Hour},
		ToClient: Faults{Delay: 1, MaxDelay: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := p.AddrFor(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{p.Addr(), addr} {
		c, err := net.Dial("tcp", a)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(frame([]byte{1, 2, 3, 4}))
		defer c.Close()
	}
	time.Sleep(100 * time.Millisecond) // the pumps are now inside their hour-long sleeps
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close sat out a delay")
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines after Close, %d before:\n%s", n, before, buf[:runtime.Stack(buf, true)])
	}
}

// AddrFor must report a failure to listen, and must not keep a listener the
// failed call returned.
func TestAddrForListenFailure(t *testing.T) {
	orig := listen
	defer func() { listen = orig }()
	real, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer real.Close()
	want := net.ErrClosed
	listen = func(string, string) (net.Listener, error) { return real, want }
	p := &Proxy{counts: map[string]int{}, live: map[net.Conn]struct{}{}}
	if addr, err := p.AddrFor(1); err != want || addr != "" {
		t.Fatalf("%q %v", addr, err)
	}
	if len(p.extra) != 0 {
		t.Fatalf("%d listeners kept after a failed listen", len(p.extra))
	}
}
