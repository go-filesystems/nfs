package nfs

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// twoOf is twinOf for two handles of one key: it returns the restarted server,
// its export and the ids of both paths.
func twoOf(t *testing.T, fsys statFailFS, p1, p2 string) (*Server, *export, handleID, handleID) {
	t.Helper()
	key, err := NewHandleKey()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := New()
	a.Export("/", fsys)
	a.SetHandleKey(key)
	ea := a.byPath["/"]
	o1, st1 := a.attrFor(ea, p1)
	o2, st2 := a.attrFor(ea, p2)
	if st1 != StatusOK || st2 != StatusOK {
		t.Fatalf("attrFor: %v %v", st1, st2)
	}
	h1 := a.handles.Handle(ea.id, p1, o1.obj)
	h2 := a.handles.Handle(ea.id, p2, o2.obj)
	b, _ := New()
	b.Export("/", fsys)
	b.SetHandleKey(key)
	return b, b.byPath["/"], idOf(h1), idOf(h2)
}

func twoTree() map[string][]string {
	return map[string][]string{"/": {"a", "b"}, "/a": {"f"}, "/b": {"g"}}
}

// X1: a walk records what it did not read WHATEVER it returns. A walk that found
// its handle but left part of the export unread must not make the next unknown
// handle STALE inside rediscoverInterval.
func TestFoundWalkRecordsWhatItDidNotRead(t *testing.T) {
	for label, cause := range map[string]error{
		"listing EIO (damaged)":      &fs.PathError{Op: "open", Path: "b", Err: syscall.EIO},
		"listing EACCES (damaged)":   &fs.PathError{Op: "open", Path: "b", Err: syscall.EACCES},
		"listing EMFILE (transient)": &fs.PathError{Op: "open", Path: "b", Err: syscall.EMFILE},
	} {
		walks := 0
		bad := map[string]error{}
		fsys := statFailFS{treeFS: treeFS{dirs: twoTree()}, bad: bad, walks: &walks}
		b, e, idF, idG := twoOf(t, fsys, "/a/f", "/b/g")
		clockAt(t, 5_000_000)
		bad["ls:/b"] = cause
		if p, st := b.rediscoverSt(e, idF); st != StatusOK || p != "/a/f" {
			t.Fatalf("%s: first walk %v at %q", label, st, p)
		}
		if _, st := b.rediscoverSt(e, idG); st == StatusStale {
			t.Errorf("%s: a live object behind an unread directory answers STALE", label)
		}
		// Control: with the directory readable and a fresh walk, it is there.
		delete(bad, "ls:/b")
		e.lastWalk = time.Time{}
		if p, st := b.rediscoverSt(e, idG); st != StatusOK || p != "/b/g" {
			t.Errorf("%s: control %v at %q", label, st, p)
		}
	}
}

// X1: the same with the cut-off: the walk finds its handle, is cut, and the next
// handle past the cut is not STALE.
func TestFoundWalkThenCutOffIsNotStale(t *testing.T) {
	walks := 0
	fsys := statFailFS{treeFS: treeFS{dirs: twoTree()}, bad: map[string]error{}, walks: &walks}
	b, e, idA, idG := twoOf(t, fsys, "/a", "/b/g")
	b.handles.max = 2
	if _, st := b.rediscoverSt(e, idA); st != StatusOK {
		t.Fatalf("first: %v", st)
	}
	if _, st := b.rediscoverSt(e, idG); st == StatusStale {
		t.Errorf("a live object past the cut answers STALE")
	}
}

// X1: a complete walk that found its handle still lets a miss inside the
// interval answer STALE: the proof is kept.
func TestCompleteFoundWalkKeepsItsStaleProof(t *testing.T) {
	walks := 0
	fsys := statFailFS{treeFS: treeFS{dirs: twoTree()}, bad: map[string]error{}, walks: &walks}
	b, e, idF, _ := twoOf(t, fsys, "/a/f", "/b/g")
	clockAt(t, 5_100_000)
	if _, st := b.rediscoverSt(e, idF); st != StatusOK {
		t.Fatalf("first: %v", st)
	}
	var nobody handleID
	if _, st := b.rediscoverSt(e, nobody); st != StatusStale {
		t.Errorf("a miss after a complete walk: %v, want STALE", st)
	}
}

// replyProc runs a wrapped fake procedure whose reply status is st, for the
// procedure number proc called on fh, with a name argument when name != "".
func replyProc(s *Server, proc uint32, fh []byte, name string, st Status) Status {
	args := xdr.NewEncoder(nil)
	args.Opaque(fh)
	if name != "" {
		args.Opaque([]byte(name))
	}
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: proc, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	p := s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
		_, _ = c.Args.Opaque()
		c.Reached = true // the fake answers about the object
		c.Res.Uint32(uint32(st))
		return rpc.StatusSuccess
	})
	p(c)
	return Status(binary.BigEndian.Uint32(res.Bytes()))
}

// X2: an OK from ANOTHER procedure on the handle does not end the window: a READ
// in JUKEBOX beside a GETATTR in OK is IO once the window has passed.
func TestOKFromAnotherProcedureDoesNotResetTheWindow(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 7_700_000)
	fh := []byte("one-file")
	var last Status
	for i := 0; i < 200; i++ { // 1000 s, a retry every 5 s
		*now = now.Add(5 * time.Second)
		last = replyProc(s, procRead, fh, "", StatusJukebox)
		if i%4 == 3 {
			replyProc(s, procGetAttr, fh, "", StatusOK) // a GETATTR every 20 s
		}
	}
	if last != StatusIO {
		t.Errorf("READ after 1000 s of JUKEBOX with a GETATTR OK beside it: %v, want IO", last)
	}
	// The same procedure's OK does end its run.
	replyProc(s, procRead, fh, "", StatusOK)
	if got := replyProc(s, procRead, fh, "", StatusJukebox); got != StatusJukebox {
		t.Errorf("after the READ itself recovered: %v, want a fresh JUKEBOX", got)
	}
}

// X2: the wrapper leaves alone a reply that is not a success or has no status
// word, on both sides of the guard.
func TestJukeboxBoundedLeavesUnreadableRepliesAlone(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 7_900_000)
	// Age the window past its end with ordinary JUKEBOX replies.
	replyProc(s, procRead, []byte("fh"), "", StatusJukebox)
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procRead, []byte("fh"), "", StatusJukebox); got != StatusIO {
		t.Fatalf("setup: %v, want IO", got)
	}
	// A failed RPC with a JUKEBOX word is not rewritten.
	args := xdr.NewEncoder(nil)
	args.Opaque([]byte("fh"))
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: procRead, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	got := s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
		c.Res.Uint32(uint32(StatusJukebox))
		return rpc.StatusSystemErr
	})(c)
	if got != rpc.StatusSystemErr || Status(binary.BigEndian.Uint32(res.Bytes())) != StatusJukebox {
		t.Errorf("failed RPC: %v, word %x", got, res.Bytes())
	}
}

// X2: a reply with no status word is returned as it is, without a read past its
// end (its own test, so a crash cannot hide the assertion of the other).
func TestJukeboxBoundedLeavesAnEmptyReplyAlone(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	args := xdr.NewEncoder(nil)
	args.Opaque([]byte("fh"))
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: procRead, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	var got rpc.Status
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("an empty reply made the wrapper panic: %v", r)
			}
		}()
		got = s.jukeboxBounded(func(c *rpc.Call) rpc.Status { return rpc.StatusSuccess })(c)
	}()
	if got != rpc.StatusSuccess || res.Len() != 0 {
		t.Errorf("empty reply: %v, %d bytes", got, res.Len())
	}
}

// X2: a procedure that names a child has one window per OBJECT (the directory
// handle and the procedure), not per name: a sibling shares the window of the
// failing directory (see TestNameSprayCostsOneRow); a name that cannot be
// decoded still gets a window.
func TestWindowIsPerChildName(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 7_800_000)
	dir := []byte("a-directory")
	replyProc(s, procLookup, dir, "first", StatusJukebox)
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procLookup, dir, "first", StatusJukebox); got != StatusIO {
		t.Fatalf("the failing child: %v, want IO", got)
	}
	if got := replyProc(s, procLookup, dir, "second", StatusJukebox); got != StatusIO {
		t.Errorf("a sibling in the failing directory: %v, want IO (one window per object)", got)
	}
	// No name argument: the key is the handle and the procedure alone.
	replyProc(s, procCreate, dir, "", StatusJukebox)
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procCreate, dir, "", StatusJukebox); got != StatusIO {
		t.Errorf("a nameless CREATE: %v, want IO", got)
	}
}

// X3: the window is absolute from the FIRST failure. A failure seen every
// window+1 s still ends in IO, and is forgotten only after transientForget.
func TestSlowRetryStillExpires(t *testing.T) {
	var tr transients
	now := clockAt(t, 8_800_000)
	var last Status
	for i := 0; i < 50; i++ {
		*now = now.Add(transientWindow + time.Second)
		last = tr.bound(1, "k", StatusJukebox)
	}
	if last != StatusIO {
		t.Errorf("a failure seen every %v for 50 rounds: %v, want IO", transientWindow+time.Second, last)
	}
	// Silence for longer than transientForget starts a fresh window.
	*now = now.Add(transientForget + time.Second)
	if got := tr.bound(1, "k", StatusJukebox); got != StatusJukebox {
		t.Errorf("after the forget time: %v, want a fresh JUKEBOX", got)
	}
}

// X5: an error that carries an errno is classified by the errno, never by the
// words a driver put around a client's name.
func TestNameInAPlainErrorDoesNotChooseTheReplyCode(t *testing.T) {
	for _, name := range []string{"not found", "no such file", "does not exist", "path escapes", "not empty", "read-only"} {
		err := fmt.Errorf("btrfs: stat %q: %w", "/"+name, syscall.EIO)
		if got := statusFor(err, StatusIO); got != StatusIO {
			t.Errorf("name %q turned an EIO into %v", name, got)
		}
	}
	// The errno itself still classifies, with no sentinel behind it.
	if got := statusFor(fmt.Errorf("x: %w", readOnlyErr()), StatusIO); got != StatusROFS {
		t.Errorf("EROFS: %v", got)
	}
	// An error with no errno is still read as text, last resort.
	if got := statusFor(fmt.Errorf("fat32: directory not empty"), StatusIO); got != StatusNotEmpty {
		t.Errorf("text without errno: %v", got)
	}
}
