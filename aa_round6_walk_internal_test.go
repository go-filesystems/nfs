package nfs

import (
	"io/fs"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

// entryErrFS is treeFS whose Stat fails with the listed error for the listed
// paths, as a driver's own error would.
type entryErrFS struct {
	treeFS
	statErr map[string]error
}

func (f entryErrFS) Stat(p string) (filesystem.Stat, error) {
	if err := f.statErr[p]; err != nil {
		return nil, &fs.PathError{Op: "stat", Path: p, Err: err}
	}
	return f.treeFS.Stat(p)
}

// walkOf mints the handle of path on a healthy tree and returns a server on the
// same key whose export is the damaged one, with the walk clock under the
// test's control.
func walkOf(t *testing.T, healthy, damaged filesystem.Filesystem, path string) (*Server, *export, handleID, *time.Time) {
	t.Helper()
	key, _ := NewHandleKey()
	a, _ := New()
	a.Export("/", healthy)
	a.SetHandleKey(key)
	obj, st := a.attrFor(a.byPath["/"], path)
	if st != StatusOK {
		t.Fatalf("attrFor(%q) = %v", path, st)
	}
	id := idOf(a.handles.Handle(a.byPath["/"].id, path, obj.obj))
	b, _ := New()
	b.Export("/", damaged)
	b.SetHandleKey(key)
	now := time.Unix(4_000_000, 0)
	old := transientClock
	t.Cleanup(func() { transientClock = old })
	transientClock = func() time.Time { return now }
	return b, b.byPath["/"], id, &now
}

// A directory whose listing fails hides the entries below it: a live handle
// under it is answered IO, never STALE.
func TestWalkListingFailureOnAParentIsNeverStale(t *testing.T) {
	b, e, id, _ := walkOf(t, treeFS{dirs: restartTree()},
		treeFS{dirs: restartTree(), broken: map[string]bool{"/a": true}}, "/a/f")
	if _, st := b.rediscoverSt(e, id); st != StatusIO {
		t.Fatalf("a listing failure below the root: %v, want I/O, never STALE", st)
	}
	// Inside the rate limit the answer is the same, not STALE.
	if _, st := b.rediscoverSt(e, id); st != StatusIO {
		t.Errorf("second miss inside the interval: %v, want I/O", st)
	}
}

// ACCES on an entry says nothing about whether the handle names it.
func TestWalkAccessDeniedOnAnEntryIsNeverStale(t *testing.T) {
	fsys := entryErrFS{treeFS: treeFS{dirs: restartTree()}, statErr: map[string]error{"/a/f": fs.ErrPermission}}
	s, e, id, _ := walkOf(t, treeFS{dirs: restartTree()}, fsys, "/a/f")
	if _, st := s.rediscoverSt(e, id); st != StatusIO {
		t.Fatalf("ACCES on an entry: %v, want I/O, never STALE", st)
	}
}

// EMFILE and ENFILE are the moment, not the object: JUKEBOX, then I/O once the
// window has passed, never STALE and never MLINK.
func TestWalkDescriptorExhaustionOnAnEntryIsNeverStale(t *testing.T) {
	for label, errno := range map[string]error{"EMFILE": errProcFiles, "ENFILE": errSysFiles} {
		fsys := entryErrFS{treeFS: treeFS{dirs: restartTree()}, statErr: map[string]error{"/a/f": errno}}
		s, e, id, now := walkOf(t, treeFS{dirs: restartTree()}, fsys, "/a/f")
		if _, st := s.rediscoverSt(e, id); st != StatusJukebox {
			t.Fatalf("%s: %v, want JUKEBOX", label, st)
		}
		// A run unseen for more than the window starts afresh, so the failure
		// is seen again at the window's end, then past it.
		*now = now.Add(transientWindow)
		if _, st := s.rediscoverSt(e, id); st != StatusJukebox {
			t.Fatalf("%s at the end of its window: %v, want JUKEBOX", label, st)
		}
		*now = now.Add(time.Second)
		if _, st := s.rediscoverSt(e, id); st != StatusIO {
			t.Errorf("%s past its window: %v, want I/O, never STALE", label, st)
		}
	}
}

// Descriptor exhaustion is not a link count, for any procedure.
func TestStatusForDescriptorExhaustionIsNotMLink(t *testing.T) {
	for label, err := range map[string]error{
		"EMFILE":  errProcFiles,
		"ENFILE":  errSysFiles,
		"wrapped": &fs.PathError{Op: "open", Path: "/too many links", Err: errProcFiles},
	} {
		if st := statusFor(err, StatusIO); st != StatusJukebox {
			t.Errorf("%s: %v, want JUKEBOX", label, st)
		}
	}
	if st := statusFor(errString("too many open files"), StatusIO); st == StatusMLink {
		t.Errorf("the words too many open files gave MLINK")
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// Only OK and NOENT count as read.
func TestUnreadRule(t *testing.T) {
	cases := []struct {
		st                 Status
		transient, damaged bool
	}{
		{StatusOK, false, false},
		{StatusNoEnt, false, false},
		{StatusJukebox, true, false},
		{StatusIO, false, true},
		{StatusAccess, false, true},
		{StatusMLink, false, true},
		{Status(99999), false, true},
	}
	for _, c := range cases {
		var tr, dm bool
		unread(c.st, &tr, &dm)
		if tr != c.transient || dm != c.damaged {
			t.Errorf("%v: transient=%v damaged=%v, want %v %v", c.st, tr, dm, c.transient, c.damaged)
		}
	}
}
