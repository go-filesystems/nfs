package rpc

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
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

// countingConn takes every write, and counts them.
type countingConn struct {
	net.Conn
	writes int
}

func (c *countingConn) Write(p []byte) (int, error)      { c.writes++; return len(p), nil }
func (c *countingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *countingConn) Close() error                     { return nil }
