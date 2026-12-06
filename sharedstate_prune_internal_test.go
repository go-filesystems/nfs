package nfs

import (
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// F3: a HandleState pins the filesystem and the table of every export id it
// ever saw, after the share is gone from every Server.
func TestSec67StatePinsRemovedExports(t *testing.T) {
	st := newState(t)
	var freed atomic.Int32
	const shares = 50
	func() {
		for i := range shares {
			fsys := newPlain()
			runtime.SetFinalizer(fsys, func(*plainFS) { freed.Add(1) })
			s, _ := New()
			if err := s.Export("/share"+strconv.Itoa(i), fsys); err != nil {
				t.Fatal(err)
			}
			if err := s.SetHandleState(st); err != nil {
				t.Fatal(err)
			}
			e := s.byPath["/share"+strconv.Itoa(i)]
			for j := range 100 {
				s.handles.gens.forget(e.id, e.tok, "/f"+strconv.Itoa(j))
			}
		}
	}()
	// The next Server exports none of them.
	s, _ := New()
	if err := s.Export("/only", newPlain()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	collect := func() {
		for range 5 {
			runtime.GC()
			time.Sleep(10 * time.Millisecond)
		}
	}
	// Control: until the owner prunes, the state keeps what it was given.
	collect()
	if freed.Load() != 0 {
		t.Fatalf("control: %d filesystems freed before Prune", freed.Load())
	}
	if n := st.Prune(s); n != shares {
		t.Errorf("Prune dropped %d exports, want %d", n, shares)
	}
	collect()
	if freed.Load() != shares {
		t.Errorf("PINNED: %d of %d removed filesystems are still referenced by the HandleState", shares-int(freed.Load()), shares)
	}
	// The export still published keeps its table.
	if len(st.gens.ex) != 1 {
		t.Errorf("tables kept after Prune = %d, want 1", len(st.gens.ex))
	}
	if st.Prune(nil) != 0 || (*HandleState)(nil).Prune(s) != 0 {
		t.Error("Prune with a nil state or Server must drop nothing")
	}
}

// A share pruned and published again is bound afresh: what a Server minted for
// it before is STALE, never another object.
func TestPrunedExportRebindsWithNewToken(t *testing.T) {
	st := newState(t)
	fsys := newPlain()
	s, _ := New()
	if err := s.Export("/a", fsys); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	e := s.byPath["/a"]
	old := e.tok
	s.handles.gens.forget(e.id, e.tok, "/x")
	before := s.handles.gens.get(e.id, e.tok, "/x")
	empty, _ := New()
	if err := empty.Export("/z", newPlain()); err != nil {
		t.Fatal(err)
	}
	if err := empty.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	if st.Prune(empty) != 1 {
		t.Fatal("Prune must drop the removed share")
	}
	again, _ := New()
	if err := again.Export("/a", fsys); err != nil {
		t.Fatal(err)
	}
	if err := again.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	e2 := again.byPath["/a"]
	if e2.tok == old {
		t.Error("a pruned export was bound again with the token it had")
	}
	if got := again.handles.gens.get(e2.id, e2.tok, "/x"); got == before {
		t.Error("history of a pruned export came back")
	}
	// The cut-off Server cannot change the new history, and reads another base.
	s.handles.gens.forget(e.id, old, "/y")
	if again.handles.gens.get(e2.id, e2.tok, "/y") != again.handles.gens.get(e2.id, e2.tok, "/never") {
		t.Error("a Server cut off by a new binding changed the table")
	}
	if s.handles.gens.get(e.id, old, "/never") == again.handles.gens.get(e2.id, e2.tok, "/never") {
		t.Error("a cut-off Server reads the generation of the current binding")
	}
}

// SetHandleState with a nil state is refused (and does not panic).
func TestSetHandleStateNil(t *testing.T) {
	s, _ := New()
	if err := s.SetHandleState(nil); err != ErrHandleKey {
		t.Fatalf("SetHandleState(nil) = %v, want ErrHandleKey", err)
	}
}
