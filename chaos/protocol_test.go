package chaos

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/faultfs"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// I2: the write verifier changes whenever acknowledged-unstable data may have
// been lost (RFC 1813 §3.3.7, §3.3.21).
func TestI2VerifierAfterRestart(t *testing.T) {
	e := newEnv(t)
	cl, root := e.client(e.addr)
	fh, err := cl.Create(root, "v", false)
	if err != nil {
		t.Fatal(err)
	}
	w, err := cl.Write(fh, 0, nfsclient.Unstable, bytes.Repeat([]byte{1}, 512))
	if err != nil || w.Status != 0 {
		t.Fatalf("write: %+v %v", w, err)
	}
	e.restart()
	st, verf, err := cl.Commit(fh) // same handle: SetHandleKey keeps it valid
	if err != nil || st != 0 {
		t.Fatalf("commit after restart: %d %v", st, err)
	}
	check(t, "I2-verifier-after-restart", verf == w.Verf,
		fmt.Sprintf("verifier %x unchanged across a server restart", verf))
}

// I2 on error: a WRITE, Sync or Close that fails may have lost data the
// server has already acknowledged; the verifier must then change so a client
// holding unstable data re-sends it. The baseline server keeps one verifier
// for its whole life.
func TestI2VerifierAfterIOError(t *testing.T) {
	cases := []struct {
		name string
		d    faultfs.Decide
	}{
		{"writeat", faultfs.Nth(faultfs.OpWriteAt, 2, faultfs.ErrIO)},
		{"sync", faultfs.Nth(faultfs.OpSync, 2, faultfs.ErrIO)},
		{"close", faultfs.Nth(faultfs.OpClose, 2, faultfs.ErrIO)},
	}
	bad := map[string]string{}
	var universe []string
	for _, c := range cases {
		universe = append(universe, c.name)
		e := newEnv(t)
		cl, root := e.client(e.addr)
		fh, err := cl.Create(root, "v", false)
		if err != nil {
			t.Fatal(err)
		}
		e.ffs.Set(c.d)
		data := bytes.Repeat([]byte{7}, 512)
		first, err := cl.Write(fh, 0, nfsclient.Unstable, data)
		if err != nil || first.Status != 0 {
			t.Fatalf("%s: first write: %+v %v", c.name, first, err)
		}
		second, err := cl.Write(fh, 512, nfsclient.Unstable, data)
		if err != nil {
			t.Fatalf("%s: second write: %v", c.name, err)
		}
		if second.Status == 0 {
			t.Fatalf("%s: injected fault did not reach the server's reply (fired %d)", c.name, e.ffs.Fired())
		}
		st, verf, err := cl.Commit(fh)
		if err != nil || st != 0 {
			t.Fatalf("%s: commit: %d %v", c.name, st, err)
		}
		if verf == first.Verf {
			bad[c.name] = "verifier unchanged after a failed " + c.name
		}
	}
	checkSubs(t, "I2-verifier-after-error", universe, bad)
}

// ---------------------------------------------------------------------------
// I5: duplicate request cache (RFC 1813 §2.5 / the DRC of RFC 8881 §2.10.6.1,
// applied to v3 by every production server): a retransmission of a
// non-idempotent call must get the first call's reply and must not run again.
// The set is SETATTR, WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR,
// RENAME, LINK.
// ---------------------------------------------------------------------------

type dupCase struct {
	name  string
	proc  uint32
	args  []byte
	setup func()                 // before the original
	mid   func()                 // after the original is answered, before the duplicate
	state func() (string, error) // observable end state, "" = none beyond replies
	want  string                 // expected end state
}

func TestI5DuplicateAfterReply(t *testing.T) {
	e := newEnv(t)
	cl, root := e.client(e.addr)
	bad := map[string]string{}
	var universe []string

	file := func(name string, n int) nfsclient.FH {
		fh, err := cl.Create(root, name, false)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if n > 0 {
			if _, err := cl.Write(fh, 0, nfsclient.FileSync, bytes.Repeat([]byte{'x'}, n)); err != nil {
				t.Fatal(err)
			}
		}
		return fh
	}
	sizeOf := func(fh nfsclient.FH) func() (string, error) {
		return func() (string, error) {
			a, err := cl.Getattr(fh)
			return fmt.Sprint(a.Size), err
		}
	}

	// Prepared objects.
	rmFile := file("rm-me", 0)
	_ = rmFile
	if _, err := cl.Mkdir(root, "rmdir-me"); err != nil {
		t.Fatal(err)
	}
	renFile := file("ren-src", 0)
	_ = renFile
	linkTarget := file("link-target", 0)
	truncFile := file("trunc", 8192)
	writeFile := file("write", 0)
	tr := blockoracle.NewTracker(5, blockSize)
	w1 := tr.Begin(1, 0, 1)
	w2 := tr.Begin(2, 0, 1)

	zero := uint64(4096)
	cases := []dupCase{
		{name: "CREATE", proc: nfsclient.ProcCreate, args: nfsclient.CreateArgs(root, "new-file", true)},
		{name: "MKDIR", proc: nfsclient.ProcMkdir, args: nfsclient.MkdirArgs(root, "new-dir")},
		{name: "SYMLINK", proc: nfsclient.ProcSymlink, args: nfsclient.SymlinkArgs(root, "new-link", "target")},
		{name: "MKNOD", proc: nfsclient.ProcMknod, args: nfsclient.MknodFifoArgs(root, "new-fifo")},
		{name: "LINK", proc: nfsclient.ProcLink, args: nfsclient.LinkArgs(linkTarget, root, "hard")},
		{name: "REMOVE", proc: nfsclient.ProcRemove, args: nfsclient.DirOpArgs(root, "rm-me")},
		{name: "RMDIR", proc: nfsclient.ProcRmdir, args: nfsclient.DirOpArgs(root, "rmdir-me")},
		{name: "RENAME", proc: nfsclient.ProcRename, args: nfsclient.RenameArgs(root, "ren-src", root, "ren-dst")},
		{
			// The duplicate must not truncate again over a later extension.
			name: "SETATTR size", proc: nfsclient.ProcSetattr,
			args: nfsclient.SetattrArgs(truncFile, nfsclient.Sattr{Size: &zero}),
			mid: func() {
				if _, err := cl.Write(truncFile, 0, nfsclient.FileSync, bytes.Repeat([]byte{'y'}, 8192)); err != nil {
					t.Fatal(err)
				}
			},
			state: sizeOf(truncFile), want: "8192",
		},
		{
			// The duplicate must not put the older block back over a newer one.
			name: "WRITE", proc: nfsclient.ProcWrite,
			args: nfsclient.WriteArgs(writeFile, 0, nfsclient.FileSync, w1.Data()),
			mid: func() {
				if _, err := cl.Write(writeFile, 0, nfsclient.FileSync, w2.Data()); err != nil {
					t.Fatal(err)
				}
			},
			state: func() (string, error) {
				b, _, err := cl.Read(writeFile, 0, blockSize)
				if bytes.Equal(b, w2.Data()) {
					return "newer", err
				}
				return "older-or-other", err
			}, want: "newer",
		},
	}

	for _, c := range cases {
		conn, err := nfsclient.Dial(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		xid := nfsclient.NextXID()
		if err := conn.SendCall(xid, nfsclient.ProgNFS, 3, c.proc, c.args); err != nil {
			t.Fatal(err)
		}
		first, err := conn.AwaitReply(xid)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.mid != nil {
			c.mid()
		}
		if err := conn.SendCall(xid, nfsclient.ProgNFS, 3, c.proc, c.args); err != nil { // the retransmission
			t.Fatal(err)
		}
		second, err := conn.AwaitReply(xid)
		conn.Close()
		if err != nil {
			t.Fatalf("%s: duplicate got no reply: %v", c.name, err)
		}
		if nfsclient.StatusOf(first) == 4 /* NOTSUPP */ || nfsclient.StatusOf(first) == 10004 {
			t.Logf("%s: not supported by this export (status %d); not judged", c.name, nfsclient.StatusOf(first))
			continue
		}
		// Two sub-cases per operation, judged independently: a regression in one
		// kind of violation must not hide behind a known failure of the other.
		universe = append(universe, c.name+"/reply")
		if !bytes.Equal(first, second) {
			bad[c.name+"/reply"] = fmt.Sprintf("original status %d, duplicate status %d (a replay must be byte-identical)",
				nfsclient.StatusOf(first), nfsclient.StatusOf(second))
		}
		if c.state != nil {
			universe = append(universe, c.name+"/clobber")
			got, err := c.state()
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				bad[c.name+"/clobber"] = fmt.Sprintf("the duplicate re-ran and clobbered a later change: end state %q, want %q", got, c.want)
			}
		}
	}
	checkSubs(t, "I5-dup-sequential", universe, bad)
}

// A duplicate that arrives while the original is STILL EXECUTING, on the same
// connection or on a second one, must wait for the original and answer with
// its reply; it must never run. The executing call is slowed by the faulting
// filesystem; its execution count tells how often the server ran it.
func TestI5DuplicateWhileInProgress(t *testing.T) {
	e := newEnv(t)
	cl, root := e.client(e.addr)
	mk := func(name string, n int) nfsclient.FH {
		fh, err := cl.Create(root, name, false)
		if err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			if _, err := cl.Write(fh, 0, nfsclient.FileSync, bytes.Repeat([]byte{'x'}, n)); err != nil {
				t.Fatal(err)
			}
		}
		return fh
	}
	rmFile := mk("rm", 0)
	_ = rmFile
	renSrc := mk("ren", 0)
	_ = renSrc
	grow := mk("grow", 0)
	trunc := mk("trunc", 8192)
	zero := uint64(0)
	const slow = 300 * time.Millisecond
	all := []faultfs.Op{faultfs.OpWriteFile, faultfs.OpWriteAt, faultfs.OpSync, faultfs.OpDeleteFile,
		faultfs.OpRename, faultfs.OpTruncPath, faultfs.OpTruncate, faultfs.OpMkDir}
	e.ffs.Set(faultfs.DelayOps(slow, all...))

	type run struct {
		name  string
		proc  uint32
		args  []byte
		execs func() int // how many times the server ran the slowed operation
	}
	runs := []run{
		{"CREATE", nfsclient.ProcCreate, nfsclient.CreateArgs(root, "c-new", true),
			func() int { return e.ffs.Count(faultfs.OpWriteFile) }},
		{"REMOVE", nfsclient.ProcRemove, nfsclient.DirOpArgs(root, "rm"),
			func() int { return e.ffs.Count(faultfs.OpDeleteFile) }},
		{"RENAME", nfsclient.ProcRename, nfsclient.RenameArgs(root, "ren", root, "ren2"),
			func() int { return e.ffs.Count(faultfs.OpRename) }},
		{"WRITE extending", nfsclient.ProcWrite, nfsclient.WriteArgs(grow, 4096, nfsclient.FileSync, bytes.Repeat([]byte{'z'}, 4096)),
			func() int { return e.ffs.Count(faultfs.OpWriteAt) + e.ffs.Count(faultfs.OpWriteFile) }},
		{"SETATTR size", nfsclient.ProcSetattr, nfsclient.SetattrArgs(trunc, nfsclient.Sattr{Size: &zero}),
			func() int { return e.ffs.Count(faultfs.OpTruncPath) + e.ffs.Count(faultfs.OpTruncate) }},
	}

	bad := map[string]string{}
	var universe []string
	for _, r := range runs {
		for _, second := range []string{"same connection", "second connection"} {
			base := r.name + "/" + second
			universe = append(universe, base+"/replies", base+"/ran-once", base+"/identical")
			before := r.execs()
			a, err := nfsclient.Dial(e.addr)
			if err != nil {
				t.Fatal(err)
			}
			b := a
			if second == "second connection" {
				if b, err = nfsclient.Dial(e.addr); err != nil {
					t.Fatal(err)
				}
			}
			a.Timeout, b.Timeout = 10*time.Second, 10*time.Second
			xid := nfsclient.NextXID()
			if err := a.SendCall(xid, nfsclient.ProgNFS, 3, r.proc, r.args); err != nil {
				t.Fatal(err)
			}
			time.Sleep(slow / 5) // the original is now executing
			if err := b.SendCall(xid, nfsclient.ProgNFS, 3, r.proc, r.args); err != nil {
				t.Fatal(err)
			}
			var ra, rb []byte
			var ea, eb error
			if b == a { // both replies arrive on one socket: read them in turn
				ra, ea = a.AwaitReply(xid)
				rb, eb = a.AwaitReply(xid)
			} else {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); ra, ea = a.AwaitReply(xid) }()
				go func() { defer wg.Done(); rb, eb = b.AwaitReply(xid) }()
				wg.Wait()
			}
			a.Close()
			if b != a {
				b.Close()
			}
			ran := r.execs() - before
			if ea != nil || eb != nil {
				bad[base+"/replies"] = fmt.Sprintf("reply errors %v / %v", ea, eb)
			}
			if ran > 1 {
				bad[base+"/ran-once"] = fmt.Sprintf("the server ran it %d times", ran)
			}
			if ea == nil && eb == nil && !bytes.Equal(ra, rb) {
				bad[base+"/identical"] = fmt.Sprintf("replies differ, status %d vs %d", nfsclient.StatusOf(ra), nfsclient.StatusOf(rb))
			}
			// Make the next round fresh: the operation succeeded once.
			e.ffs.Set(nil)
			switch r.name {
			case "CREATE":
				_ = cl.Remove(root, "c-new")
			case "REMOVE":
				mk("rm", 0)
			case "RENAME":
				_ = cl.Rename(root, "ren2", root, "ren")
			case "SETATTR size":
				if _, err := cl.Write(trunc, 0, nfsclient.FileSync, bytes.Repeat([]byte{'x'}, 8192)); err != nil {
					t.Fatal(err)
				}
			}
			e.ffs.Set(faultfs.DelayOps(slow, all...))
		}
	}
	e.ffs.Set(nil)
	checkSubs(t, "I5-dup-inprogress", universe, bad)
}
