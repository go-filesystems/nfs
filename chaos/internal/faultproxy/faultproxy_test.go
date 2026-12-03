package faultproxy

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"testing"
	"time"
)

// backend accepts connections, reads whole records and reports them on got;
// whatever is sent on reply is written back to the (last) connection.
type backend struct {
	ln   net.Listener
	got  chan []byte
	conn chan net.Conn
}

func newBackend(t *testing.T) *backend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &backend{ln: ln, got: make(chan []byte, 1024), conn: make(chan net.Conn, 16)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.conn <- c
			go func() {
				defer c.Close()
				for {
					p, err := readRecord(c)
					if err != nil {
						return
					}
					b.got <- p
				}
			}()
		}
	}()
	return b
}

func (b *backend) recv(t *testing.T, within time.Duration) ([]byte, bool) {
	t.Helper()
	select {
	case p := <-b.got:
		return p, true
	case <-time.After(within):
		return nil, false
	}
}

func dial(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func start(t *testing.T, b *backend, cfg Config) *Proxy {
	t.Helper()
	p, err := Start(b.ln.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestStartListenFailure(t *testing.T) {
	orig := listen
	defer func() { listen = orig }()
	want := io.ErrClosedPipe
	// The fake returns a usable listener AND the error, so a Start that
	// ignored the error would carry on and be seen to, not crash.
	real, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer real.Close()
	listen = func(string, string) (net.Listener, error) { return real, want }
	if p, err := Start("127.0.0.1:1", Config{}); err != want || p != nil {
		t.Fatalf("%v %v", p, err)
	}
}

// A pump whose destination fails must stop, not go on reading its source.
func TestPumpStopsWhenTheDestinationFails(t *testing.T) {
	p := &Proxy{counts: map[string]int{}, live: map[net.Conn]struct{}{}}
	p.cfg.Store(&Config{})
	srcIn, src := net.Pipe()
	dstOut, dst := net.Pipe()
	dstOut.Close() // every write to dst fails
	done := make(chan struct{})
	go func() {
		p.pump(1, "c2s", src, &sink{c: dst}, src, dst)
		close(done)
	}()
	srcIn.Write(frame([]byte("one record")))
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("pump kept reading after its destination failed")
	}
	srcIn.Close()
}

// A pump whose SOURCE ends must stop: reading an ended source again and again
// is a spin, not a pump.
func TestPumpStopsWhenTheSourceEnds(t *testing.T) {
	p := &Proxy{counts: map[string]int{}, live: map[net.Conn]struct{}{}}
	p.cfg.Store(&Config{})
	srcIn, src := net.Pipe()
	dstOut, dst := net.Pipe()
	defer dstOut.Close()
	done := make(chan struct{})
	go func() {
		p.pump(1, "c2s", src, &sink{c: dst}, src, dst)
		close(done)
	}()
	srcIn.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the pump kept reading a source that had ended")
	}
}

// With Fragment set, the wire really carries more fragments than records.
func TestFragmentFaultPutsManyFragmentsOnTheWire(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	frags := make(chan int, 1)
	const records = 20
	go func() {
		c, err := ln.Accept()
		if err != nil {
			frags <- -1
			return
		}
		defer c.Close()
		n := 0
		for r := 0; r < records; r++ {
			for final := false; !final; n++ {
				var out []byte
				if _, final, err = readFragment(c, out); err != nil {
					frags <- -1
					return
				}
			}
		}
		frags <- n
	}()
	p, err := Start(ln.Addr().String(), Config{ToServer: Faults{Fragment: 1}, Seed: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := dial(t, p)
	for i := 0; i < records; i++ {
		c.Write(frame(bytes.Repeat([]byte("x"), 400)))
	}
	select {
	case n := <-frags:
		if n <= records {
			t.Fatalf("%d fragments for %d records: the Fragment fault did not fragment", n, records)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backend never saw the records")
	}
}

func TestHandleOnAClosedProxy(t *testing.T) {
	b := newBackend(t)
	p := &Proxy{target: b.ln.Addr().String(), live: map[net.Conn]struct{}{}, closed: true}
	cl, sv := net.Pipe()
	defer sv.Close()
	p.handle(cl, 1)
	if len(p.live) != 0 {
		t.Fatalf("a closed proxy tracks %d connections", len(p.live))
	}
	sv.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := sv.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("client side must be closed: %v", err)
	}
	// An unreachable target closes the client too. The fake dial returns a
	// live connection AND the error, so ignoring the error would show.
	origDial := dialTarget
	defer func() { dialTarget = origDial }()
	live, liveEnd := net.Pipe()
	defer liveEnd.Close()
	dialTarget = func(string, string) (net.Conn, error) { return live, io.ErrClosedPipe }
	p2 := &Proxy{target: "127.0.0.1:1", live: map[net.Conn]struct{}{}}
	cl2, sv2 := net.Pipe()
	defer sv2.Close()
	p2.handle(cl2, 1)
	sv2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := sv2.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("unreachable target: %v", err)
	}
	// The backend saw its connection close.
	c := <-b.conn
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("backend connection left open: %v", err)
	}
}

func TestWriteFragmentsReportsWriteErrors(t *testing.T) {
	for seed := uint64(0); seed < 50; seed++ {
		cl, sv := net.Pipe()
		sv.Close()
		s := &sink{c: cl}
		if err := s.writeFragments(bytes.Repeat([]byte{1}, 300), rand.New(rand.NewPCG(seed, 2))); err == nil {
			t.Fatalf("seed %d: a write to a closed peer reported success", seed)
		}
		cl.Close()
	}
	// A failure in a later fragment is reported too.
	cl, sv := net.Pipe()
	go func() { io.CopyN(io.Discard, sv, 20); sv.Close() }()
	s := &sink{c: cl}
	if err := s.writeFragments(bytes.Repeat([]byte{1}, 3000), rand.New(rand.NewPCG(1, 1))); err == nil {
		t.Fatal("late failure not reported")
	}
}

func TestStartFailsOnNothing(t *testing.T) {
	// Start listens locally; a bad target only matters when a client connects.
	// The dial fails but hands back a live connection, so a proxy that
	// ignored the failure would be seen to carry on, not to crash.
	origDial := dialTarget
	defer func() { dialTarget = origDial }()
	live, liveEnd := net.Pipe()
	defer liveEnd.Close()
	dialTarget = func(string, string) (net.Conn, error) { return live, io.ErrClosedPipe }
	p, err := Start("127.0.0.1:1", Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := dial(t, p)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a client of an unreachable target must see its connection closed")
	}
}

func TestPassThrough(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{Seed: 1})
	c := dial(t, p)
	for i := 0; i < 5; i++ {
		msg := bytes.Repeat([]byte{byte('a' + i)}, 10+i)
		c.Write(frame(msg))
		got, ok := b.recv(t, 2*time.Second)
		if !ok || !bytes.Equal(got, msg) {
			t.Fatalf("record %d: %q %v", i, got, ok)
		}
	}
	if len(p.Counts()) != 0 || len(p.Events()) != 0 {
		t.Fatalf("faults fired on a clean config: %v", p.Counts())
	}
	if p.Seed() != 1 {
		t.Fatal("seed")
	}
}

func TestDrop(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{ToServer: Faults{Drop: 1}})
	c := dial(t, p)
	c.Write(frame([]byte("lost")))
	if got, ok := b.recv(t, 300*time.Millisecond); ok {
		t.Fatalf("a dropped record arrived: %q", got)
	}
	if p.Counts()["drop"] != 1 {
		t.Fatalf("counts %v", p.Counts())
	}
	// The connection survives a drop.
	p.SetConfig(Config{})
	c.Write(frame([]byte("kept")))
	if got, ok := b.recv(t, 2*time.Second); !ok || string(got) != "kept" {
		t.Fatalf("%q %v", got, ok)
	}
}

func TestDupDeliversTwice(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{ToServer: Faults{Dup: 1, MaxDelay: time.Millisecond}})
	c := dial(t, p)
	c.Write(frame([]byte("twice")))
	for i := 0; i < 2; i++ {
		if got, ok := b.recv(t, 2*time.Second); !ok || string(got) != "twice" {
			t.Fatalf("copy %d: %q %v", i, got, ok)
		}
	}
	p.Quiesce()
	if got, ok := b.recv(t, 200*time.Millisecond); ok {
		t.Fatalf("a third copy: %q", got)
	}
	if p.Counts()["dup"] != 1 {
		t.Fatalf("counts %v", p.Counts())
	}
}

func TestReorderDeliversAllAndDelayDelays(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{ToServer: Faults{Reorder: 1, MaxDelay: 30 * time.Millisecond}, Seed: 5})
	c := dial(t, p)
	want := map[string]bool{}
	for i := 0; i < 8; i++ {
		m := strings.Repeat(string(rune('A'+i)), 4)
		want[m] = true
		c.Write(frame([]byte(m)))
	}
	p.Quiesce()
	for i := 0; i < 8; i++ {
		got, ok := b.recv(t, 2*time.Second)
		if !ok || !want[string(got)] {
			t.Fatalf("%q %v", got, ok)
		}
		delete(want, string(got))
	}
	if len(want) != 0 {
		t.Fatalf("lost %v", want)
	}
	if p.Counts()["reorder"] != 8 {
		t.Fatalf("counts %v", p.Counts())
	}

	p.SetConfig(Config{ToServer: Faults{Delay: 1, MaxDelay: 60 * time.Millisecond}})
	t0 := time.Now()
	for i := 0; i < 5; i++ {
		c.Write(frame([]byte("d")))
		if _, ok := b.recv(t, 2*time.Second); !ok {
			t.Fatal("delayed record lost")
		}
	}
	if time.Since(t0) < 20*time.Millisecond || p.Counts()["delay"] != 5 {
		t.Fatalf("no delay observed: %v %v", time.Since(t0), p.Counts())
	}
}

func TestResetClosesBothSides(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{ToServer: Faults{Reset: 1}})
	c := dial(t, p)
	c.Write(frame([]byte("x")))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client side not closed")
	}
	if _, ok := b.recv(t, 200*time.Millisecond); ok {
		t.Fatal("a reset record was delivered")
	}
	if p.Counts()["reset"] != 1 {
		t.Fatalf("counts %v", p.Counts())
	}
}

func TestFragmentReframes(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{ToServer: Faults{Fragment: 1}, Seed: 9})
	c := dial(t, p)
	msg := bytes.Repeat([]byte("0123456789"), 40)
	for i := 0; i < 20; i++ {
		c.Write(frame(msg))
		if got, ok := b.recv(t, 2*time.Second); !ok || !bytes.Equal(got, msg) {
			t.Fatalf("round %d: %d bytes %v", i, len(got), ok)
		}
	}
	if p.Counts()["fragment"] != 20 {
		t.Fatalf("counts %v", p.Counts())
	}
}

// wireFragments counts the fragments writeFragments produces on the wire.
func TestWriteFragmentsShapes(t *testing.T) {
	var many, split, zero, single int
	splitCh := make(chan int, 1)
	for seed := uint64(0); seed < 200; seed++ {
		cl, sv := net.Pipe()
		payload := bytes.Repeat([]byte{7}, 300)
		go func() {
			s := &sink{c: cl}
			s.writeFragments(payload, rand.New(rand.NewPCG(seed, 1)))
			splitCh <- s.splits
			cl.Close()
		}()
		raw, _ := io.ReadAll(sv)
		var back []byte
		rest := raw
		frags, sawZero := 0, false
		for len(rest) >= 4 {
			v := binary.BigEndian.Uint32(rest)
			n := int(v &^ 0x8000_0000)
			if n == 0 && v&0x8000_0000 == 0 {
				sawZero = true
			}
			back = append(back, rest[4:4+n]...)
			rest = rest[4+n:]
			frags++
			if v&0x8000_0000 != 0 {
				break
			}
		}
		if !bytes.Equal(back, payload) || len(rest) != 0 {
			t.Fatalf("seed %d: reassembled %d bytes, %d left", seed, len(back), len(rest))
		}
		if frags > 1 {
			many++
		} else {
			single++
		}
		if sawZero {
			zero++
		}
		if <-splitCh > 0 {
			split++
		}
	}
	if many == 0 || single == 0 || zero == 0 || split == 0 {
		t.Fatalf("shapes not covered: many %d single %d zero-length %d split record mark %d", many, single, zero, split)
	}
}

func TestWriteFragmentsEmptyAndOneByte(t *testing.T) {
	for _, n := range []int{0, 1} {
		cl, sv := net.Pipe()
		go func() {
			(&sink{c: cl}).writeFragments(make([]byte, n), rand.New(rand.NewPCG(1, 1)))
			cl.Close()
		}()
		raw, _ := io.ReadAll(sv)
		if len(raw) != 4+n || binary.BigEndian.Uint32(raw) != 0x8000_0000|uint32(n) {
			t.Fatalf("n=%d: % x", n, raw)
		}
	}
}

func TestReadRecord(t *testing.T) {
	// Two fragments, the first non-final.
	var w bytes.Buffer
	w.Write([]byte{0, 0, 0, 3, 'a', 'b', 'c', 0x80, 0, 0, 2, 'd', 'e'})
	got, err := readRecord(&w)
	if err != nil || string(got) != "abcde" {
		t.Fatalf("%q %v", got, err)
	}
	// Truncated header, truncated body.
	if _, err := readRecord(bytes.NewReader([]byte{0, 0})); err == nil {
		t.Fatal("short header accepted")
	}
	if _, err := readRecord(bytes.NewReader([]byte{0x80, 0, 0, 5, 'a'})); err == nil {
		t.Fatal("short body accepted")
	}
	// Over the cap: refused before allocating.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 0x8000_0000|uint32(maxRecord+1))
	if _, err := readRecord(bytes.NewReader(hdr[:])); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("oversized record: %v", err)
	}
	// Exactly the cap is allowed by the check (then the body is short).
	binary.BigEndian.PutUint32(hdr[:], 0x8000_0000|uint32(maxRecord))
	if _, err := readRecord(bytes.NewReader(hdr[:])); err == nil || strings.Contains(err.Error(), "over") {
		t.Fatalf("a record of exactly the cap must pass the size check: %v", err)
	}
	// A record built of many fragments that sums over the cap is refused.
	var many bytes.Buffer
	chunk := 1 << 20
	for i := 0; i < 9; i++ {
		binary.BigEndian.PutUint32(hdr[:], uint32(chunk))
		many.Write(hdr[:])
		many.Write(make([]byte, chunk))
	}
	if _, err := readRecord(&many); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("fragments summing over the cap: %v", err)
	}
}

func TestSameSeedSameDecisions(t *testing.T) {
	run := func(seed int64) []Event {
		b := newBackend(t)
		p := start(t, b, Config{Seed: seed, ToServer: Faults{Drop: 0.3, Dup: 0.3, Fragment: 0.3, Delay: 0.3, MaxDelay: time.Millisecond}})
		c := dial(t, p)
		for i := 0; i < 60; i++ {
			c.Write(frame([]byte{byte(i), 1, 2, 3}))
		}
		time.Sleep(200 * time.Millisecond)
		p.Quiesce()
		return p.Events()
	}
	a, b2, other := run(42), run(42), run(43)
	if len(a) == 0 {
		t.Fatal("no events")
	}
	if len(a) != len(b2) {
		t.Fatalf("same seed, %d vs %d events", len(a), len(b2))
	}
	for i := range a {
		if a[i] != b2[i] {
			t.Fatalf("event %d differs: %v vs %v", i, a[i], b2[i])
		}
	}
	same := len(a) == len(other)
	for i := 0; same && i < len(a); i++ {
		same = a[i] == other[i]
	}
	if same {
		t.Fatal("a different seed made the same decisions")
	}
}

func TestDirectionsAreIndependent(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{ToClient: Faults{Drop: 1}})
	c := dial(t, p)
	c.Write(frame([]byte("up")))
	if got, ok := b.recv(t, 2*time.Second); !ok || string(got) != "up" {
		t.Fatal("c2s must be clean")
	}
	sc := <-b.conn
	sc.Write(frame([]byte("down")))
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("s2c record not dropped")
	}
	var down int
	for _, e := range p.Events() {
		if e.Dir == "s2c" && e.Kind == "drop" {
			down++
		}
	}
	if down != 1 {
		t.Fatalf("events %v", p.Events())
	}
}

func TestDescribeAndEventString(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{Seed: 77, ToServer: Faults{Drop: 0.5}})
	d := p.Describe()
	if !strings.Contains(d, "seed=77") || !strings.Contains(d, "Drop:0.5") {
		t.Fatal(d)
	}
	e := Event{Conn: 2, Dir: "c2s", Record: 3, Kind: "dup", Size: 40}
	if e.String() != "conn2 c2s rec#3 dup (40B)" {
		t.Fatal(e.String())
	}
}

func TestEventsAreBoundedAndCountsAreNot(t *testing.T) {
	p := &Proxy{counts: map[string]int{}}
	for i := 0; i < maxEvents+50; i++ {
		p.note(1, "c2s", i, "drop", 1)
	}
	if len(p.Events()) != maxEvents || p.Counts()["drop"] != maxEvents+50 {
		t.Fatalf("%d events, %d counted", len(p.Events()), p.Counts()["drop"])
	}
	// The returned copies are independent.
	p.Counts()["drop"] = 0
	p.Events()[0].Kind = "x"
	if p.Counts()["drop"] == 0 || p.Events()[0].Kind == "x" {
		t.Fatal("Counts/Events leak internal state")
	}
}

func TestResetAllAndClose(t *testing.T) {
	b := newBackend(t)
	p := start(t, b, Config{})
	c := dial(t, p)
	c.Write(frame([]byte("hi")))
	b.recv(t, 2*time.Second)
	p.ResetAll()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("ResetAll left the connection open")
	}
	// The proxy accepts new connections after ResetAll.
	c2 := dial(t, p)
	c2.Write(frame([]byte("again")))
	if got, ok := b.recv(t, 2*time.Second); !ok || string(got) != "again" {
		t.Fatal("proxy unusable after ResetAll")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp", p.Addr(), 300*time.Millisecond); err == nil {
		t.Fatal("a closed proxy still accepts")
	}
}

func TestTrackRefusesAfterClose(t *testing.T) {
	p := &Proxy{live: map[net.Conn]struct{}{}}
	a, _ := net.Pipe()
	if !p.track(a, true) || len(p.live) != 1 {
		t.Fatal("track add")
	}
	if !p.track(a, false) || len(p.live) != 0 {
		t.Fatal("track remove")
	}
	p.closed = true
	if p.track(a, true) || len(p.live) != 0 {
		t.Fatal("track after close must refuse")
	}
}

func TestRSTOnNonTCP(t *testing.T) {
	a, b := net.Pipe()
	rst(a) // not a *net.TCPConn: must still close
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("not closed")
	}
}

func TestFrame(t *testing.T) {
	f := frame([]byte("abc"))
	if !bytes.Equal(f, []byte{0x80, 0, 0, 3, 'a', 'b', 'c'}) {
		t.Fatalf("% x", f)
	}
}
