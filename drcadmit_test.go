package nfs_test

import (
	"sync/atomic"
	"testing"

	"github.com/go-filesystems/nfs"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// TestAReplayedAnswerIsJudgedByTheGateFirst: AllowCall is called on EVERY
// operation (doc.go), so a retransmission the gate now refuses must not be
// served the answer the duplicate request cache kept for its first copy. The
// refused copy runs and answers the procedure's own refusal; once the gate
// admits the caller again, the next copy is answered from the cache (running
// it again would answer NOENT or EXIST, not the first copy's OK).
func TestAReplayedAnswerIsJudgedByTheGateFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(w *wire, root, file []byte) nfs.Status
	}{
		{"REMOVE", func(w *wire, root, _ []byte) nfs.Status {
			return w.removeName(12, root, "hello.txt")
		}},
		{"RENAME", func(w *wire, root, _ []byte) nfs.Status {
			return w.renameIn(root, "hello.txt", "moved.txt")
		}},
		{"LINK", func(w *wire, root, file []byte) nfs.Status {
			st, _ := w.nfsCall(15, func(e *xdr.Encoder) {
				e.Opaque(file)
				e.Opaque(root)
				e.String("linked.txt")
			})
			return st
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writable atomic.Bool
			writable.Store(true)
			addr := serve(t, func(s *nfs.Server) {
				if err := s.Export("/", &capFS{memFS: fixture()}, nfs.ReadWrite(), nfs.AllowCall(func(*rpc.Call) (bool, bool) {
					return true, writable.Load()
				})); err != nil {
					t.Fatal(err)
				}
			})
			w := dial(t, addr)
			root := w.mount("/")
			file, st := w.lookup(root, "hello.txt")
			if st != nfs.StatusOK {
				t.Fatalf("LOOKUP = %v", st)
			}
			again := func() nfs.Status {
				w.xid--
				return tc.op(w, root, file)
			}
			if st := tc.op(w, root, file); st != nfs.StatusOK {
				t.Fatalf("first copy = %v, want OK", st)
			}
			writable.Store(false)
			if st := again(); st != nfs.StatusROFS {
				t.Fatalf("a retransmission the gate refuses = %v, want ROFS (not the cached answer)", st)
			}
			writable.Store(true)
			if st := again(); st != nfs.StatusOK {
				t.Fatalf("a retransmission the gate admits = %v, want the cached OK", st)
			}
		})
	}
}

// TestARetryAfterJukeboxRunsAgain: the Linux client sends a call answered
// NFS3ERR_JUKEBOX again with the SAME xid (nfs3_async_handle_jukebox restarts
// the rpc_rqst it holds). A kept JUKEBOX would be replayed to every retry and
// the procedure would never run again; the retry must run it.
func TestARetryAfterJukeboxRunsAgain(t *testing.T) {
	var fail atomic.Bool
	var renames atomic.Int32
	fs := failingIdentityFS{idCap{&capFS{memFS: fixture()}}, &fail, &renames}
	c1, _, root := twoClients(t, fs)
	c1.createFile(root, "f")
	fail.Store(true)
	if st := c1.renameIn(root, "f", "g"); st != nfs.StatusJukebox {
		t.Fatalf("RENAME with an unreadable identity = %v, want JUKEBOX", st)
	}
	fail.Store(false)
	c1.xid-- // the same call, retried
	if st := c1.renameIn(root, "f", "g"); st != nfs.StatusOK {
		t.Fatalf("the same-xid retry of a JUKEBOX RENAME = %v, want OK (it must run again)", st)
	}
	if n := renames.Load(); n != 1 {
		t.Fatalf("the driver renamed %d times, want 1", n)
	}
}

// TestACachedProcedureWithUnreadableArgumentsRunsUncached: arguments the gate
// cannot read (no handle, a handle that names nothing, a RENAME cut after its
// first handle) are not admitted to the cache; the procedure answers them.
func TestACachedProcedureWithUnreadableArgumentsRunsUncached(t *testing.T) {
	addr := serve(t, func(s *nfs.Server) {
		if err := s.Export("/", &capFS{memFS: fixture()}, nfs.ReadWrite()); err != nil {
			t.Fatal(err)
		}
	})
	w := dial(t, addr)
	root := w.mount("/")
	for _, tc := range []struct {
		name string
		proc uint32
		args func(e *xdr.Encoder)
	}{
		{"no handle", 12, func(*xdr.Encoder) {}},
		{"a forged handle", 12, func(e *xdr.Encoder) { e.Opaque(make([]byte, len(root))); e.String("x") }},
		{"RENAME without its first name", 14, func(e *xdr.Encoder) { e.Opaque(root) }},
	} {
		for range 2 {
			r := w.callBytes(nfs.ProgramNFS, nfs.VersionNFS, tc.proc, encode(tc.args))
			if r.replyStat != replyAccepted {
				t.Fatalf("%s: reply_stat = %d", tc.name, r.replyStat)
			}
			w.xid--
		}
		w.xid++
	}
}

func encode(fn func(*xdr.Encoder)) []byte {
	e := xdr.NewEncoder(nil)
	fn(e)
	return e.Bytes()
}
