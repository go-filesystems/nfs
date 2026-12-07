package nfs

import (
	"testing"
	"time"

	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// rvRunWriter is rvRun for an attacker that holds write permission: the
// answers it gets are about its OTHER handle, and must not end the run.
func rvRunWriter(t *testing.T, victim, attacker func() Status, wantAttacker Status) {
	t.Helper()
	ios := 0
	for i := 0; i < 80; i++ {
		*rvNow = rvNow.Add(5 * time.Second)
		if attacker != nil && i%5 == 4 {
			if st := attacker(); st != wantAttacker {
				t.Fatalf("attacker %v want %v", st, wantAttacker)
			}
		}
		got := victim()
		if got == StatusIO {
			ios++
		} else if got != StatusJukebox {
			t.Fatalf("victim %v", got)
		}
	}
	if ios == 0 {
		t.Errorf("victim stayed in JUKEBOX for 400 s")
	}
}

// A definite answer about the object (here OK) ends a run: the same call
// failing again later gets a fresh window rather than the old one's remainder.
// It pins the one place that marks a RENAME or a LINK as having reached the
// object.
func TestS4DefiniteAnswerEndsTheRun(t *testing.T) {
	for name, call := range map[string]func(*testing.T, *Server, []byte, []byte) Status{
		"rename": func(t *testing.T, s *Server, root, f []byte) Status { return rvRename(t, s, root, "a", "b") },
		"link":   func(t *testing.T, s *Server, root, f []byte) Status { return rvLink(t, s, f, root, "n") },
	} {
		t.Run(name, func(t *testing.T) {
			fail := true
			s, root, f := rvServer(t, &fail)
			rvNow = clockAt(t, 19_850_000)
			for i := 0; i < 9; i++ {
				*rvNow = rvNow.Add(5 * time.Second)
				fail = i != 4
				got := call(t, s, root, f)
				want := StatusJukebox
				if i == 4 {
					want = StatusOK
				}
				if got != want {
					t.Fatalf("step %d: %v want %v", i, got, want)
				}
			}
		})
	}
}

// COMMIT marks the call only for a caller that may write: a read-only
// caller's OK (no Sync was made) must never end a run.
func TestS4CommitReachedOnlyForWriter(t *testing.T) {
	for _, readOnly := range []bool{true, false} {
		fail := false
		s, _, f := rvServer(t, &fail)
		rvReadOnly = readOnly
		a := xdr.NewEncoder(nil)
		a.Opaque(f)
		a.Uint64(0)
		a.Uint32(0)
		c := &rpc.Call{Proc: procCommit, Args: xdr.NewDecoder(a.Bytes()), Res: xdr.NewEncoder(nil)}
		if rs := s.procCommit(c); rs != rpc.StatusSuccess {
			t.Fatalf("rpc status %v", rs)
		}
		rvReadOnly = false
		if c.Reached == readOnly {
			t.Errorf("readOnly=%v: Reached=%v", readOnly, c.Reached)
		}
	}
}

func staleHandle(s *Server) []byte {
	var bogus objID
	bogus[0] = 0x5a
	return s.handles.Handle(s.byPath["/a"].id, "/g", bogus)
}

// A WRITER whose RENAME names a stale to-directory is answered STALE about
// that other handle: the victim's run on the from-name goes on.
func TestS4RenameStaleToDirByWriterEndsNoRun(t *testing.T) {
	fail := true
	s, root, _ := rvServer(t, &fail)
	stale := staleHandle(s)
	rvNow = clockAt(t, 19_600_000)
	rvRunWriter(t, func() Status { return rvRename(t, s, root, "a", "b") },
		func() Status {
			a := xdr.NewEncoder(nil)
			a.Opaque(root)
			a.String("a")
			a.Opaque(stale)
			a.String("b")
			return rvCall(t, s, procRename, s.procRename, a)
		}, StatusStale)
}

// A WRITER whose LINK crosses exports is answered XDEV about its other
// handle: the victim's run goes on.
func TestS4LinkXDevByWriterEndsNoRun(t *testing.T) {
	fail := true
	s, root, f := rvServer(t, &fail)
	if err := s.Export("/b", rvFS{fail: &fail}); err != nil {
		t.Fatal(err)
	}
	eb := s.byPath["/b"]
	// The attacker's export shares the top 4 bytes of its id with the victim's
	// (an id is a keyed 64-bit value; the 12 bytes after a handle show only
	// those), which is what made XDEV match the victim's old who.
	delete(s.byID, eb.id)
	eb.id = s.byPath["/a"].id ^ 1
	s.byID[eb.id] = eb
	// The generation table is keyed by export id (#67): bind under the new
	// one, as Export does, or every handle of /b is STALE.
	eb.tok = s.handles.gens.bind(eb.id, eb.fs)
	eb.ro = false
	eb.allow = func(*rpc.Call) (bool, bool) { return true, true }
	rb, st := s.attrFor(eb, "/")
	if st != StatusOK {
		t.Fatalf("attrFor /b: %v", st)
	}
	other := s.handles.Handle(eb.id, "/", rb.obj)
	rvNow = clockAt(t, 19_700_000)
	rvRunWriter(t, func() Status { return rvLink(t, s, f, root, "n") },
		func() Status { return rvLink(t, s, f, other, "n") }, StatusXDev)
}
