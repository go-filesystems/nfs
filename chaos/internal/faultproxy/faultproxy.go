// Package faultproxy is a fault-injecting TCP proxy that understands ONC RPC
// record marking (RFC 5531 §11).
//
// It sits between an NFS client and server and, per whole RPC record, can
// drop it, delay it, reorder it (hold it back while later records pass),
// duplicate it, re-frame it as many small fragments (with fragment boundaries
// falling anywhere, including inside the 4-byte record mark), or reset the
// TCP connection with an RST. Every decision comes from a seeded generator, so
// a failing run prints a seed that replays the same decisions for the same
// record sequence (timing between goroutines remains the scheduler's).
//
// Faults per direction are independent: the client-to-server side models a
// lost or repeated CALL, the server-to-client side a lost or repeated REPLY.
package faultproxy

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Faults is the per-direction fault mix. Each field is the probability, per
// record, of that fault; they are drawn independently in the order Reset,
// Drop, Fragment, Dup, Reorder, Delay.
type Faults struct {
	Drop     float64
	Dup      float64
	Reorder  float64
	Delay    float64
	Reset    float64
	Fragment float64
	// MaxDelay bounds every sleep (Delay, Reorder holds, delayed Dup). Zero
	// means 5 ms.
	MaxDelay time.Duration
}

// Config configures a proxy.
type Config struct {
	Seed     int64
	ToServer Faults
	ToClient Faults
}

// Event is one injected fault.
type Event struct {
	Conn   int
	Dir    string // "c2s" or "s2c"
	Record int    // 0-based index of the record on that direction of that connection
	Kind   string
	Size   int
}

func (e Event) String() string {
	return fmt.Sprintf("conn%d %s rec#%d %s (%dB)", e.Conn, e.Dir, e.Record, e.Kind, e.Size)
}

// maxRecord is the largest reassembled record the proxy will carry.
const maxRecord = 8 << 20

const maxEvents = 20000

// Proxy is a running proxy.
type Proxy struct {
	ln     net.Listener
	target string
	cfg    atomic.Pointer[Config]
	seed   int64

	run  sync.WaitGroup // accept loop and pumps; Close joins them
	conn atomic.Int32
	stop chan struct{} // closed by Close: cuts every pending sleep short

	mu      sync.Mutex
	idle    *sync.Cond // signalled when delayed reaches zero
	delayed int        // delayed or reordered writes still pending
	events  []Event
	counts  map[string]int
	live    map[net.Conn]struct{}
	extra   []net.Listener // per-stream listeners (AddrFor)
	closed  bool
}

// listen is net.Listen; a test replaces it to make Start's listen fail.
var listen = net.Listen

// dialTarget is net.Dial; a test replaces it to make the dial fail.
var dialTarget = net.Dial

// Start listens on a loopback port and forwards to target.
func Start(target string, cfg Config) (*Proxy, error) {
	ln, err := listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{ln: ln, target: target, seed: cfg.Seed, stop: make(chan struct{}), counts: map[string]int{}, live: map[net.Conn]struct{}{}}
	p.idle = sync.NewCond(&p.mu)
	p.cfg.Store(&cfg)
	p.run.Add(1)
	go func() {
		defer p.run.Done()
		p.accept()
	}()
	return p, nil
}

// Addr is the address clients should dial.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Seed returns the seed, for failure messages.
func (p *Proxy) Seed() int64 { return p.seed }

// SetConfig replaces the fault mix for records not yet read. Connections keep
// their generators, so the seed still determines the draws.
func (p *Proxy) SetConfig(cfg Config) { p.cfg.Store(&cfg) }

// Events returns the injected faults so far (bounded).
func (p *Proxy) Events() []Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Event(nil), p.events...)
}

// Counts returns how many times each kind of fault fired.
func (p *Proxy) Counts() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int, len(p.counts))
	for k, v := range p.counts {
		out[k] = v
	}
	return out
}

// Describe is a one-line summary for a failing test.
func (p *Proxy) Describe() string {
	c := p.cfg.Load()
	return fmt.Sprintf("faultproxy seed=%d toServer=%+v toClient=%+v fired=%v", p.seed, c.ToServer, c.ToClient, p.Counts())
}

// Quiesce waits until every delayed or reordered record has been delivered, so
// that no late copy of an earlier record can still arrive.
func (p *Proxy) Quiesce() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.delayed > 0 {
		p.idle.Wait()
	}
}

// later runs f on its own goroutine as a pending delayed write, which Quiesce
// and Close wait for. The count lives under mu, so a late start never races a
// waiter the way a WaitGroup Add against Wait would.
func (p *Proxy) later(f func()) {
	p.mu.Lock()
	p.delayed++
	p.mu.Unlock()
	go func() {
		f()
		p.mu.Lock()
		p.delayed--
		if p.delayed == 0 {
			p.idle.Broadcast()
		}
		p.mu.Unlock()
	}()
}

// ResetAll aborts every live connection with an RST.
func (p *Proxy) ResetAll() {
	p.mu.Lock()
	var cs []net.Conn
	for c := range p.live {
		cs = append(cs, c)
	}
	p.mu.Unlock()
	for _, c := range cs {
		rst(c)
	}
}

// Close stops listening and drops every connection.
func (p *Proxy) Close() error {
	p.mu.Lock()
	first := !p.closed
	p.closed = true
	extra := p.extra
	p.mu.Unlock()
	if first {
		close(p.stop)
	}
	err := p.ln.Close()
	for _, ln := range extra {
		_ = ln.Close()
	}
	p.ResetAll()
	p.run.Wait() // the accept loop, and the handle it may be inside
	p.Quiesce()
	return err
}

func rst(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func (p *Proxy) note(conn int, dir string, rec int, kind string, size int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts[kind]++
	if len(p.events) < maxEvents {
		p.events = append(p.events, Event{conn, dir, rec, kind, size})
	}
}

func (p *Proxy) track(c net.Conn, add bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if add {
		if p.closed {
			return false
		}
		p.live[c] = struct{}{}
	} else {
		delete(p.live, c)
	}
	return true
}

// streamBase separates the ids of per-stream listeners from accept order: the
// stream id of the k-th connection to AddrFor(s) is s*streamBase+k, and plain
// accept-order ids stay below it.
const streamBase = 1 << 16

// AddrFor returns the address of a listener dedicated to one client stream (a
// worker). Each connection to it draws its decisions from a generator keyed by
// (seed, stream, k-th connection of that stream) instead of the accept order
// across ALL clients, so with one stream per worker the same seed replays the
// same decisions however the workers interleave. stream must be >= 1.
func (p *Proxy) AddrFor(stream int) (string, error) {
	if stream < 1 || stream >= 1<<14 {
		return "", fmt.Errorf("faultproxy: stream %d out of range", stream)
	}
	ln, err := listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		ln.Close()
		return "", net.ErrClosed
	}
	p.extra = append(p.extra, ln)
	p.run.Add(1) // under mu and before closed is set: never races Close's Wait
	p.mu.Unlock()
	go func() {
		defer p.run.Done()
		var k int
		for c, err := ln.Accept(); err == nil; c, err = ln.Accept() {
			k++
			p.handle(c, stream*streamBase+k)
		}
	}()
	return ln.Addr().String(), nil
}

func (p *Proxy) accept() {
	for c, err := p.ln.Accept(); err == nil; c, err = p.ln.Accept() {
		p.handle(c, int(p.conn.Add(1)))
	}
}

// handle connects an accepted client connection to the target and starts the
// two pumps. A closed proxy, or an unreachable target, closes the client.
func (p *Proxy) handle(c net.Conn, n int) {
	s, err := dialTarget("tcp", p.target)
	if err != nil {
		c.Close()
		return
	}
	if !p.track(c, true) || !p.track(s, true) {
		p.track(c, false)
		c.Close()
		s.Close()
		return
	}
	cs := &sink{c: c}
	ss := &sink{c: s}
	// handle runs inside the accept goroutine, which is itself counted in run,
	// so this Add never races the Wait in Close.
	p.run.Add(2)
	go func() { defer p.run.Done(); p.pump(n, "c2s", c, ss, c, s) }()
	go func() { defer p.run.Done(); p.pump(n, "s2c", s, cs, c, s) }()
}

// sleep waits d, or less when the proxy is closing so Close does not sit out a
// delay it no longer needs.
func (p *Proxy) sleep(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-p.stop:
	}
}

// sink serialises whole-record writes to one socket.
type sink struct {
	mu     sync.Mutex
	c      net.Conn
	splits int // record marks written as two TCP writes (observable by tests)
}

func (s *sink) write(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.c.Write(b)
	return err
}

// writeFragments writes payload as a record of several fragments. Boundaries
// are random, a record mark may itself be split across two TCP writes, and a
// zero-length non-final fragment is allowed (RFC 5531 §11 does not forbid it).
func (s *sink) writeFragments(payload []byte, rng *rand.Rand) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := &stickyWriter{c: s.c}
	rest := payload
	for last := false; !last; {
		n := len(rest)
		last = true
		if n > 1 && rng.IntN(8) != 0 {
			n = 1 + rng.IntN(min(n-1, 64))
			last = false
		}
		var hdr [4]byte
		v := uint32(n)
		if last {
			v |= 0x8000_0000
		}
		binary.BigEndian.PutUint32(hdr[:], v)
		if rng.IntN(3) == 0 {
			cut := 1 + rng.IntN(3)
			s.splits++
			w.write(hdr[:cut])
			time.Sleep(time.Duration(rng.IntN(300)) * time.Microsecond)
			w.write(hdr[cut:])
		} else {
			w.write(hdr[:])
		}
		w.write(rest[:n])
		rest = rest[n:]
		if !last && rng.IntN(16) == 0 { // a zero-length fragment in the middle
			w.write(make([]byte, 4))
		}
	}
	return w.err
}

// stickyWriter remembers the first write error and skips later writes.
type stickyWriter struct {
	c   net.Conn
	err error
}

func (w *stickyWriter) write(b []byte) {
	if w.err == nil {
		_, w.err = w.c.Write(b)
	}
}

// readFragment appends one fragment to out and reports whether it was the last.
func readFragment(r io.Reader, out []byte) ([]byte, bool, error) {
	var hdr [4]byte
	_, herr := io.ReadFull(r, hdr[:])
	v := binary.BigEndian.Uint32(hdr[:])
	if herr != nil {
		v = 0 // a short header says nothing; the error is returned below
	}
	n := int(v &^ 0x8000_0000)
	if n > maxRecord-len(out) { // not len(out)+n: that can overflow a 32-bit int
		return nil, false, fmt.Errorf("faultproxy: record over %d bytes", maxRecord)
	}
	off := len(out)
	out = append(out, make([]byte, n)...)
	_, berr := io.ReadFull(r, out[off:])
	return out, v&0x8000_0000 != 0, cmp.Or(herr, berr)
}

// readRecord reads one record and returns its reassembled payload.
func readRecord(r io.Reader) ([]byte, error) {
	var (
		out   []byte
		final bool
		err   error
	)
	for !final && err == nil {
		out, final, err = readFragment(r, out)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func frame(payload []byte) []byte {
	b := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(b, 0x8000_0000|uint32(len(payload)))
	copy(b[4:], payload)
	return b
}

func (p *Proxy) pump(conn int, dir string, src net.Conn, dst *sink, a, b net.Conn) {
	defer func() { rst(a); rst(b); p.track(a, false); p.track(b, false) }()
	di := uint64(0)
	if dir == "s2c" {
		di = 1
	}
	rng := rand.New(rand.NewPCG(uint64(p.seed), uint64(conn)<<1|di))
	for rec := 0; ; rec++ {
		payload, err := readRecord(src)
		if err != nil {
			return
		}
		cfg := p.cfg.Load()
		f := cfg.ToServer
		if dir == "s2c" {
			f = cfg.ToClient
		}
		maxd := f.MaxDelay
		if maxd <= 0 {
			maxd = 5 * time.Millisecond
		}
		pick := func(prob float64) bool { return prob > 0 && rng.Float64() < prob }
		sleepFor := func() time.Duration { return time.Duration(rng.Int64N(int64(maxd) + 1)) }
		size := len(payload)

		if pick(f.Reset) {
			p.note(conn, dir, rec, "reset", size)
			return
		}
		if pick(f.Drop) {
			p.note(conn, dir, rec, "drop", size)
			continue
		}
		frag := pick(f.Fragment)
		dup := pick(f.Dup)
		reorder := pick(f.Reorder)
		delay := pick(f.Delay)
		send := func(rng *rand.Rand) error {
			if frag {
				return dst.writeFragments(payload, rng)
			}
			return dst.write(frame(payload))
		}
		if frag {
			p.note(conn, dir, rec, "fragment", size)
		}
		if delay {
			p.note(conn, dir, rec, "delay", size)
			p.sleep(sleepFor())
		}
		if dup {
			p.note(conn, dir, rec, "dup", size)
			d := sleepFor()
			// The copy is re-framed like the original when the record is
			// fragmented, with its own generator (rand.Rand is not concurrent).
			dupRng := rand.New(rand.NewPCG(rng.Uint64(), rng.Uint64()))
			p.later(func() {
				p.sleep(d)
				if frag {
					_ = dst.writeFragments(payload, dupRng)
					return
				}
				_ = dst.write(frame(payload))
			})
		}
		if reorder {
			p.note(conn, dir, rec, "reorder", size)
			d := sleepFor()
			// rand.Rand is not safe for concurrent use: the late send gets its
			// own generator, drawn from this one while still on the pump goroutine.
			late := rand.New(rand.NewPCG(rng.Uint64(), rng.Uint64()))
			p.later(func() {
				p.sleep(d)
				_ = send(late)
			})
			continue
		}
		if err := send(rng); err != nil {
			return
		}
	}
}
