package chaos

import (
	"bytes"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/faultfs"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// A failing medium must never produce an acknowledgement: ENOSPC, EIO, a short
// write, a failing Sync and a failing Close each answer an error status.
func TestMediumFailuresAreNeverAcknowledged(t *testing.T) {
	cases := []struct {
		name string
		d    faultfs.Decide
	}{
		{"ENOSPC", faultfs.Nth(faultfs.OpWriteAt, 1, faultfs.ErrNoSpace)},
		{"EIO", faultfs.Nth(faultfs.OpWriteAt, 1, faultfs.ErrIO)},
		{"short write", faultfs.ShortNth(1, 100, faultfs.ErrIO)},
		{"sync", faultfs.Nth(faultfs.OpSync, 1, faultfs.ErrIO)},
		{"close", faultfs.Nth(faultfs.OpClose, 1, faultfs.ErrIO)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			cl, root := e.client(e.addr)
			fh, err := cl.Create(root, "f", false)
			if err != nil {
				t.Fatal(err)
			}
			// Creating may itself write through the faulting wrapper: arm the
			// fault only now, so the first OpenFile+WriteAt is the WRITE below.
			e.ffs.Set(c.d)
			tr := blockoracle.NewTracker(1, blockSize)
			w := tr.Begin(1, 0, 1)
			res, err := cl.Write(fh, 0, nfsclient.FileSync, w.Data())
			if err != nil {
				t.Fatal(err)
			}
			if res.Status == 0 {
				t.Fatalf("a failed %s was acknowledged (fired %d)", c.name, e.ffs.Fired())
			}
			w.Reject()
			if e.ffs.Fired() != 1 {
				t.Fatalf("fault fired %d times, want 1", e.ffs.Fired())
			}
			// A retry of the same write succeeds and the data is whole.
			e.ffs.Set(nil)
			w2 := tr.Begin(1, 0, 1)
			res, err = cl.Write(fh, 0, nfsclient.FileSync, w2.Data())
			if err != nil || res.Status != 0 {
				t.Fatalf("retry: %+v %v", res, err)
			}
			w2.Ack()
			got, err := cl.ReadAll(fh, blockSize, blockSize)
			if err != nil {
				t.Fatal(err)
			}
			if v := tr.CheckRead(tr.Tick(), 0, got); len(v) != 0 {
				t.Fatalf("after retry: %v", v)
			}
		})
	}
}

// The server keeps serving, and acknowledged data stays intact, while the
// medium fails every third write and every fifth sync.
func TestIntegrityUnderMediumFaults(t *testing.T) {
	e := newEnv(t)
	w := newWorkload(t, e, e.addr, 11)
	w.useUnstable = false
	e.ffs.Set(func(op faultfs.Op, n, sz int) faultfs.Action {
		switch {
		case op == faultfs.OpWriteAt && n%3 == 0:
			return faultfs.Action{Err: faultfs.ErrNoSpace, Short: -1}
		case op == faultfs.OpSync && n%5 == 0:
			return faultfs.Action{Err: faultfs.ErrIO, Short: -1}
		}
		return faultfs.Action{Short: -1}
	})
	w.run(t, e.addr)
	if w.failWrites == 0 || w.okWrites == 0 {
		t.Fatalf("faults did not mix with successes: %d ok, %d failed", w.okWrites, w.failWrites)
	}
	w.verdicts(t, "medium/")
}

// A slow Sync (a busy disk) delays replies but loses nothing, and a reader
// sees either the old or the new block, never a torn one.
func TestIntegrityUnderSlowSync(t *testing.T) {
	e := newEnv(t)
	w := newWorkload(t, e, e.addr, 13)
	w.useUnstable = false
	w.opsEach = size(10, 60)
	e.ffs.Set(faultfs.SlowSync(5 * time.Millisecond))
	w.run(t, e.addr)
	w.verdicts(t, "slowsync/")
}

// The wrapper is transparent when nothing is injected.
func TestFaultFSTransparent(t *testing.T) {
	e := newEnv(t)
	cl, root := e.client(e.addr)
	fh, err := cl.Create(root, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{3}, 4096)
	if res, err := cl.Write(fh, 0, nfsclient.FileSync, data); err != nil || res.Status != 0 {
		t.Fatal(res, err)
	}
	got, _, err := cl.Read(fh, 0, 4096)
	if err != nil || !bytes.Equal(got, data) || e.ffs.Fired() != 0 {
		t.Fatalf("read %d bytes, err %v, fired %d", len(got), err, e.ffs.Fired())
	}
}
