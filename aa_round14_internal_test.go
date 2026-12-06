package nfs

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// E2: a blip in which two children failed and were both answered leaves nothing
// behind: the next blip, well inside transientForget, gets its own window.
func TestAnsweredMultiRunDoesNotPoisonTheNextBlip(t *testing.T) {
	var tr transients
	now := clockAt(t, 17_000_000)
	a, b := whoOf("a"), whoOf("b")
	for blip := 0; blip < 5; blip++ {
		if got := tr.boundBy(1, "dir", a, StatusJukebox); got != StatusJukebox {
			t.Fatalf("blip %d, a: %v, want a fresh JUKEBOX", blip, got)
		}
		if got := tr.boundBy(1, "dir", b, StatusJukebox); got != StatusJukebox {
			t.Fatalf("blip %d, b: %v, want a fresh JUKEBOX", blip, got)
		}
		tr.recoveredBy(1, "dir", a)
		tr.recoveredBy(1, "dir", b)
		if !tr.idle() {
			t.Fatalf("blip %d: every child answered, the run is still there", blip)
		}
		*now = now.Add(40 * time.Second) // far inside transientForget
	}
}

// E2, the other side: one child still failing keeps the run, whoever else is
// answered, and more children than a row names exactly make it silence-only.
func TestMultiRunEndsOnlyWhenEveryChildIsAnswered(t *testing.T) {
	var tr transients
	clockAt(t, 17_100_000)
	a, b := whoOf("a"), whoOf("b")
	tr.failingBy(1, "dir", a)
	tr.failingBy(1, "dir", b)
	tr.failingBy(1, "dir", a) // a again: still two children
	tr.recoveredBy(1, "dir", a)
	if tr.idle() {
		t.Fatal("the answer to a ended the run b is failing in")
	}
	tr.recoveredBy(1, "dir", b)
	if !tr.idle() {
		t.Fatal("both answered, the run is still there")
	}
	for i := 0; i <= transientKids; i++ { // one child too many
		tr.failingBy(1, "dir", whoOf(fmt.Sprint("c", i)))
	}
	for i := 0; i <= transientKids; i++ {
		tr.recoveredBy(1, "dir", whoOf(fmt.Sprint("c", i)))
	}
	if tr.idle() {
		t.Fatal("a run of more children than a row names was ended by answers")
	}
}

// readCall runs a wrapped procedure for READ of one range of fh answering st.
func readCall(s *Server, fh []byte, offset uint64, st Status) Status {
	args := xdr.NewEncoder(nil)
	args.Opaque(fh)
	args.Uint64(offset)
	args.Uint32(4096)
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: procRead, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	p := s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
		_, _ = c.Args.Opaque()
		c.Reached = true
		c.Res.Uint32(uint32(st))
		return rpc.StatusSuccess
	})
	p(c)
	return Status(binary.BigEndian.Uint32(res.Bytes()))
}

// E3: a READ of one range that is answered OK must not end the run of another
// range of the same file that keeps failing: they are not the same call.
func TestAnswerForAnotherRangeDoesNotRestartAFailingRead(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 17_200_000)
	fh := []byte("one-file")
	var got Status
	for i := 0; i < 80; i++ { // 400 s, a retry every 5 s
		got = readCall(s, fh, 0, StatusJukebox)
		readCall(s, fh, 1<<20, StatusOK)
		if i >= 7 && got != StatusIO {
			t.Fatalf("step %d (%d s): %v, want IO", i, 5*i, got)
		}
		*now = now.Add(5 * time.Second)
	}
	// the same range answered ends its own run
	readCall(s, fh, 0, StatusOK)
	if got = readCall(s, fh, 0, StatusJukebox); got != StatusJukebox {
		t.Errorf("a failure after the same range was answered: %v, want a fresh JUKEBOX", got)
	}
}

// The stand-in of a nameless call is the first 12 bytes after the handle (an
// offset and a count): nothing for a call with no more arguments, whatever is
// there for a short or long one, and never an error.
func TestCallWindowKeyNamelessWho(t *testing.T) {
	mk := func(rest []byte) (string, uint64) {
		e := xdr.NewEncoder(nil)
		e.Opaque([]byte("fh"))
		raw := append(e.Bytes(), rest...)
		d := xdr.NewDecoder(raw)
		_, _ = d.Opaque()
		return callWindowKey(procRead, []byte("fh"), d)
	}
	if _, w := mk(nil); w != 0 {
		t.Errorf("no arguments: who %d, want 0", w)
	}
	long := make([]byte, 40)
	long[11] = 1
	other := append([]byte(nil), long...)
	other[30] = 9 // beyond the first 12 bytes: the same call
	_, w1 := mk(long)
	_, w2 := mk(other)
	if w1 == 0 || w1 != w2 {
		t.Errorf("long arguments: %d and %d, want equal and non-zero", w1, w2)
	}
	if _, w := mk([]byte{0, 0, 0, 1}); w == 0 {
		t.Errorf("a 4-byte rest: who 0, want a stand-in")
	}
	if _, w := mk([]byte{1, 2, 3, 4, 5}); w != 0 { // not padded: undecodable
		t.Errorf("a 5-byte rest: who %d, want 0", w)
	}
}
