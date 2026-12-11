package rpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/go-filesystems/inflight"
)

// A reply nobody reads is cut at the first window, not at the IdleTimeout: it
// held the call's token until then, and a server has only so many.
func TestAReplyNobodyReadsIsCutAtTheWindow(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	const window = 100 * time.Millisecond
	w := &connWriter{c: srv, raw: srv, idle: time.Minute, window: window}
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		n, err := w.Write(make([]byte, 4*writeStep))
		done <- result{n, err}
	}()
	select {
	case r := <-done:
		if !errors.Is(r.err, os.ErrDeadlineExceeded) || r.n != 0 {
			t.Fatalf("Write = %d, %v; want 0 and a deadline error", r.n, r.err)
		}
		if d := time.Since(start); d < window-20*time.Millisecond {
			t.Fatalf("cut after %v, before the window of %v", d, window)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a reply nobody reads outlived its window: it has the whole IdleTimeout")
	}
	// The connection went with it: that is what wakes its reader.
	_ = cli.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := cli.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after the cut = %v, want io.EOF", err)
	}
}

// A client that takes a step in each window gets the whole reply, however
// many windows that is; one that stops is cut one window later, with what it
// took counted.
func TestAReplyReadInStepsOutlivesTheWindow(t *testing.T) {
	const window = 200 * time.Millisecond
	const steps = 6

	srv, cli := net.Pipe()
	defer cli.Close()
	w := &connWriter{c: srv, raw: srv, idle: time.Minute, window: window}
	reply := make([]byte, steps*writeStep+5)
	for i := range reply {
		reply[i] = byte(i)
	}
	sent := append([]byte(nil), reply...)
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		n, err := w.Write(reply)
		done <- result{n, err}
	}()
	got := make([]byte, 0, len(sent))
	buf := make([]byte, writeStep)
	for len(got) < len(sent) {
		time.Sleep(window / 4) // steps+1 of them: more than one window in all
		n, err := io.ReadFull(cli, buf[:min(writeStep, len(sent)-len(got))])
		if err != nil {
			t.Fatalf("after %d bytes: %v", len(got), err)
		}
		got = append(got, buf[:n]...)
	}
	r := <-done
	if r.err != nil || r.n != len(sent) {
		t.Fatalf("Write = %d, %v; want %d", r.n, r.err, len(sent))
	}
	if string(got) != string(sent) {
		t.Fatal("the reply read in steps is not the reply written")
	}
	if d := time.Since(start); d < window {
		t.Fatalf("the reply took %v, within one window of %v: the test proves nothing", d, window)
	}

	// One step and a half taken, then nothing.
	srv, cli = net.Pipe()
	defer cli.Close()
	w = &connWriter{c: srv, raw: srv, idle: time.Minute, window: window}
	go func() {
		n, err := w.Write(make([]byte, 4*writeStep))
		done <- result{n, err}
	}()
	if _, err := io.ReadFull(cli, make([]byte, writeStep+writeStep/2)); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if !errors.Is(r.err, os.ErrDeadlineExceeded) || r.n != writeStep+writeStep/2 {
			t.Fatalf("Write = %d, %v; want %d and a deadline error", r.n, r.err, writeStep+writeStep/2)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a reply its client stopped reading outlived its window")
	}
}

// Without a window the reply has the IdleTimeout, whole, in one write; and
// the whole reply never has more than the IdleTimeout, window or not.
func TestAReplyHasTheIdleTimeoutAtTheMost(t *testing.T) {
	for _, window := range []time.Duration{0, time.Minute} {
		srv, cli := net.Pipe()
		w := &connWriter{c: srv, raw: srv, idle: 100 * time.Millisecond, window: window}
		done := make(chan error, 1)
		go func() {
			_, err := w.Write(make([]byte, 2*writeStep))
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("window %v: Write = %v, want a deadline error", window, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("window %v: a reply nobody reads outlived the IdleTimeout", window)
		}
		cli.Close()
	}

	// No window: one write of the whole reply.
	c := &countingConn{}
	w := &connWriter{c: c, raw: c}
	if n, err := w.Write(make([]byte, 3*writeStep)); err != nil || n != 3*writeStep || c.writes != 1 {
		t.Fatalf("no window: Write = %d, %v in %d writes; want one", n, err, c.writes)
	}
	// A window: a step at a time, and an empty reply is still one write.
	c = &countingConn{}
	w = &connWriter{c: c, raw: c, window: time.Minute}
	if n, err := w.Write(make([]byte, 3*writeStep+1)); err != nil || n != 3*writeStep+1 || c.writes != 4 {
		t.Fatalf("a window: Write = %d, %v in %d writes; want 4", n, err, c.writes)
	}
	c.writes = 0
	if n, err := w.Write(nil); err != nil || n != 0 || c.writes != 1 {
		t.Fatalf("an empty reply: Write = %d, %v in %d writes; want one", n, err, c.writes)
	}
}

// A record that holds bytes takes the room there is for its next fragment,
// whoever is waiting. It was refused as soon as one record waited: under load
// somebody always does, so every record of several fragments was dropped with
// room to spare.
func TestAChargeThatHoldsBytesGrowsPastAWaiter(t *testing.T) {
	b := inflight.NewBudget(100000)
	if !b.TryAcquire(60000) {
		t.Fatal("an empty budget refused 60000")
	}
	ch := &charge{b: b, ctx: context.Background()} // no deadline: a wait is for ever
	if err := ch.grow(30000); err != nil {
		t.Fatal(err)
	}
	// A waiter for more than the 10000 left.
	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { waited <- b.Acquire(ctx, 50000) }()
	// It is queued once the budget refuses, to one who holds nothing, a byte
	// that is free.
	for deadline := time.Now().Add(10 * time.Second); b.TryAcquire(1); {
		b.Release(1)
		if time.Now().After(deadline) {
			t.Fatal("the waiter never queued")
		}
		time.Sleep(time.Millisecond)
	}

	done := make(chan error, 1)
	go func() { done <- ch.grow(30001) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("grow by one byte, 10000 free, behind a waiter = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a charge holding 30000 bytes waits for one more")
	}
	if ch.n != 30001 || b.InUse() != 90001 {
		t.Fatalf("charged %d, budget %d; want 30001 and 90001", ch.n, b.InUse())
	}
	// Past the room there is, it is refused, and does not wait.
	go func() { done <- ch.grow(40001) }()
	select {
	case err := <-done:
		if !errors.Is(err, errRecordBudget) {
			t.Fatalf("grow past the room = %v, want errRecordBudget", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a charge holding bytes waits for room")
	}
	if ch.n != 30001 || b.InUse() != 90001 {
		t.Fatalf("after the refusal: charged %d, budget %d; want 30001 and 90001", ch.n, b.InUse())
	}
	// And the waiter was not robbed of its turn: it is served from what the
	// holders give back.
	ch.release()
	b.Release(60000)
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("the waiter = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter was never served")
	}
	cancel()
	if b.InUse() != 50000 {
		t.Fatalf("the budget holds %d bytes, want the waiter's 50000", b.InUse())
	}
}

// A record is charged nothing for the size its mark announces until it has
// filled the buffer the connection already has.
func TestAMarkAloneHoldsNothingOfTheBudget(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}
	const size = 1 << 20
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], lastFragment|size)
	for _, sent := range []int{0, 1, smallBuffer - 1} {
		ch := roomy()
		r := io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader(make([]byte, sent)))
		got, err := s.readRecord(r, make([]byte, 0, smallBuffer), ch)
		if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			t.Fatalf("%d bytes sent: readRecord = %v", sent, err)
		}
		if ch.n != 0 || cap(got) != smallBuffer {
			t.Errorf("%d bytes sent of %d announced: %d charged, a buffer of %d", sent, size, ch.n, cap(got))
		}
	}
	// Once that is filled, the fragment is charged whole, before more is read.
	ch := roomy()
	r := io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader(make([]byte, smallBuffer)))
	if _, err := s.readRecord(r, make([]byte, 0, smallBuffer), ch); !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		t.Fatalf("readRecord = %v", err)
	}
	if ch.n != size {
		t.Errorf("%d bytes sent of %d announced: %d charged, want the fragment", smallBuffer, size, ch.n)
	}
}

// The same on a server: connections that announce a record and send no more
// than the server keeps for each of them hold nothing of the budget, so they
// cannot keep the records of others out of it.
func TestConnectionsThatAnnounceAndStallHoldNothing(t *testing.T) {
	emptyLentBuffers()
	const size = 1 << 20
	s := &Server{MaxRecordBytes: 4*size + smallBuffer, RecordTimeout: 30 * time.Second}
	addr := rangedServer(t, s, map[uint32]Proc{1: func(*Call) Status { return StatusSuccess }}, nil)
	b, _ := s.recordBudget()
	msg := callMsg(7, 2, testProg, testVers, 1, AuthNull, nil, make([]byte, size))
	rec := oneFragment(msg).Bytes()

	// Sixteen stalled records of a megabyte, on a budget of four.
	stalled := make([]net.Conn, 16)
	for i := range stalled {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		stalled[i] = c
		if _, err := c.Write(rec[:4+smallBuffer-1]); err != nil {
			t.Fatal(err)
		}
	}
	// A whole record is served meanwhile, at once: it waits for nobody.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(rec); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, hdr4()); err != nil {
		t.Fatalf("a record that fits, beside connections that stall: %v", err)
	}
	waitInUse(t, b, 0)
	// The stalled ones were being read all along: one more byte each, and
	// the budget is full of them.
	for _, c := range stalled {
		if _, err := c.Write(rec[4+smallBuffer-1 : 4+smallBuffer+1]); err != nil {
			t.Fatal(err)
		}
	}
	waitFull(t, b, size)
}

func hdr4() []byte { return make([]byte, 4) }

// countingConn takes every write, and counts them.
type countingConn struct {
	net.Conn
	writes int
}

func (c *countingConn) Write(p []byte) (int, error)      { c.writes++; return len(p), nil }
func (c *countingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *countingConn) Close() error                     { return nil }
