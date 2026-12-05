package nfs

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// scriptedIdentityFS is a driver whose Identity answers what a test says, one
// answer for every call until it is changed.
type scriptedIdentityFS struct {
	nopFS
	err *error
}

func (f scriptedIdentityFS) Identity(string) (ino, gen uint64, err error) {
	if *f.err != nil {
		return 0, 0, *f.err
	}
	return 42, 0xfeedface, nil
}

func scriptedServer(t *testing.T) (*Server, *export, *error) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var ierr error
	if err := s.Export("/a", scriptedIdentityFS{err: &ierr}); err != nil {
		t.Fatal(err)
	}
	return s, s.byPath["/a"], &ierr
}

// A driver whose Identity fails once, about an object that is alive and
// unchanged, must not turn its handles STALE, in either direction: a handle
// that was durable when the failure came, and a handle minted during it.
func TestTransientIdentityErrorIsNeverStale(t *testing.T) {
	s, e, ierr := scriptedServer(t)
	a, st := s.attrFor(e, "/f")
	if st != StatusOK {
		t.Fatal(st)
	}
	if _, st := s.attrOf(e, "/f", a.obj); st != StatusOK {
		t.Fatalf("control: %v", st)
	}
	// Direction 1: the handle is durable, one check meets an error.
	*ierr = fmt.Errorf("open: %w", errors.New("too many open files"))
	_, st1 := s.attrOf(e, "/f", a.obj)
	// Direction 2: a handle is minted during an error. It must not be minted.
	b, st2 := s.attrFor(e, "/g")
	*ierr = nil
	if st1 != StatusJukebox || st2 != StatusJukebox {
		t.Errorf("a transient Identity error answered %v and %v, want JUKEBOX for both", st1, st2)
	}
	if b.obj != (objID{}) {
		t.Errorf("an identity was made up during a transient error: %x", b.obj)
	}
	// Once the driver answers again, the durable handle is still the object.
	if _, st := s.attrOf(e, "/f", a.obj); st != StatusOK {
		t.Errorf("after the error: %v, want OK", st)
	}
	// And a transient error reaches the client as JUKEBOX even for a path it
	// names for the first time (no handle involved).
	*ierr = errors.New("out of memory")
	if _, st := s.attrFor(e, "/h"); st != StatusJukebox {
		t.Errorf("attrFor: %v, want JUKEBOX", st)
	}
}

// An unsupported identity is a statement about the filesystem: the fallback
// is used, it is the same one every time, and it is never JUKEBOX.
func TestUnsupportedIdentityKeepsTheFallback(t *testing.T) {
	s, e, ierr := scriptedServer(t)
	*ierr = fmt.Errorf("no handles here: %w", errors.ErrUnsupported)
	a, st := s.attrFor(e, "/f")
	if st != StatusOK {
		t.Fatal(st)
	}
	if a.obj == mkObjID(42, 0xfeedface) {
		t.Error("the driver's identity was used although it said unsupported")
	}
	b, st := s.attrFor(e, "/f")
	if st != StatusOK || b.obj != a.obj {
		t.Errorf("two reads of one object: %x then %x (%v)", a.obj, b.obj, st)
	}
	if _, st := s.attrOf(e, "/f", a.obj); st != StatusOK {
		t.Errorf("attrOf: %v, want OK", st)
	}
}

// An object the driver says is gone answers NOENT from attrFor and STALE from
// attrOf, the way a path with nothing at it does.
func TestIdentityOfAMissingObjectIsGone(t *testing.T) {
	s, e, ierr := scriptedServer(t)
	a, _ := s.attrFor(e, "/f")
	*ierr = fmt.Errorf("lstat: %w", fs.ErrNotExist)
	if _, st := s.attrFor(e, "/f"); st != StatusNoEnt {
		t.Errorf("attrFor: %v, want NOENT", st)
	}
	if _, st := s.attrOf(e, "/f", a.obj); st != StatusStale {
		t.Errorf("attrOf: %v, want STALE", st)
	}
}
