package nfs

import (
	"errors"
	"testing"
	"time"
)

// pickyFS is treeFS whose Identity fails transiently for the listed paths only.
type pickyFS struct {
	treeFS
	bad map[string]bool
}

func (f pickyFS) Identity(p string) (uint64, uint64, error) {
	if f.bad[p] {
		return 0, 0, errors.New("too many open files")
	}
	return f.treeFS.Identity(p)
}

// The walk reads the root and then every entry below it; either one being
// unreadable right now makes the verdict JUKEBOX, and either one being past its
// window (answering I/O) counts as read. Each is asserted alone, so that neither
// hides the other.
func TestRediscoverVerdictForTheRootAndForAnEntryAlone(t *testing.T) {
	for _, bad := range []string{"/", "/a/f"} {
		fs := pickyFS{treeFS: treeFS{dirs: restartTree()}, bad: map[string]bool{bad: true}}
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Export("/", fs); err != nil {
			t.Fatal(err)
		}
		e := s.byPath["/"]
		var nobody handleID
		now := time.Unix(3_000_000, 0)
		old := transientClock
		transientClock = func() time.Time { return now }
		if _, st := s.rediscoverSt(e, nobody); st != StatusJukebox {
			t.Fatalf("%s unreadable: %v, want JUKEBOX", bad, st)
		}
		if !e.lastWalk.IsZero() {
			t.Errorf("%s unreadable: the walk was counted against the interval", bad)
		}
		now = now.Add(transientWindow)
		if _, st := s.rediscoverSt(e, nobody); st != StatusJukebox {
			t.Fatalf("%s at the end of its window: %v, want JUKEBOX", bad, st)
		}
		now = now.Add(time.Second)
		if _, st := s.rediscoverSt(e, nobody); st != StatusIO {
			t.Errorf("%s past its window (known damaged): %v, want I/O, never STALE", bad, st)
		}
		if e.lastWalk.IsZero() {
			t.Errorf("%s past its window: the walk was not counted against the interval", bad)
		}
		transientClock = old
	}
}
