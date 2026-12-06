package nfs

import (
	"bytes"
	"errors"
	"strconv"
	"sync"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// plainFS is a driver with no Identifier and no InodeStability (embedding the
// interface hides what treeFS adds), held by pointer so two values compare.
type plainFS struct{ filesystem.Filesystem }

func newPlain() *plainFS {
	return &plainFS{treeFS{dirs: map[string][]string{"/": {"a"}, "/a": {"f", "g"}}}}
}

func stateKey2(t *testing.T) []byte { return bytes.Repeat([]byte{7}, HandleKeySize) }

func stateKey(t *testing.T) []byte {
	t.Helper()
	key, err := NewHandleKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// shared builds a Server over fsys at "/" holding st.
func shared(t *testing.T, st *HandleState, fsys filesystem.Filesystem) (*Server, *export) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/", fsys); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	return s, s.byPath["/"]
}

func newState(t *testing.T) *HandleState {
	t.Helper()
	st, err := NewHandleState(stateKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Two Servers sharing the state: a handle below the root from A resolves on B,
// and the history of A's changes carries over.
func TestSharedStateCarriesABelowRootHandleAndItsHistory(t *testing.T) {
	st, fsys := newState(t), newPlain()
	a, ea := shared(t, st, fsys)
	f, s1 := a.attrFor(ea, "/a/f")
	g0, s2 := a.attrFor(ea, "/a/g")
	if s1 != StatusOK || s2 != StatusOK {
		t.Fatal(s1, s2)
	}
	h := a.handles.Handle(ea.id, "/a/f", f.obj)
	a.handles.gens.forget(ea.id, ea.tok, "/a/g") // A changed /a/g
	g1, _ := a.attrFor(ea, "/a/g")
	if g1.obj == g0.obj {
		t.Fatal("a change did not move the generation")
	}

	b, eb := shared(t, st, fsys)
	if ea.id != eb.id {
		t.Fatal("the export id changed between Servers")
	}
	if p, ok := b.rediscover(eb, idOf(h)); !ok || p != "/a/f" {
		t.Fatalf("rediscover on the next Server = (%q, %v)", p, ok)
	}
	if _, stt := b.attrOf(eb, "/a/f", f.obj); stt != StatusOK {
		t.Fatalf("below-root handle on the next Server = %v, want OK", stt)
	}
	if _, stt := b.attrOf(eb, "/a/g", g1.obj); stt != StatusOK {
		t.Fatalf("handle of the changed path on the next Server = %v, want OK", stt)
	}
	if _, stt := b.attrOf(eb, "/a/g", g0.obj); stt != StatusStale {
		t.Fatalf("handle from before the change = %v, want STALE", stt)
	}
}

// Delete then create at a path, then swap: the old handle is STALE, it does not
// alias the new file, and the counter does not restart.
func TestSharedStateDoesNotAliasAfterDeleteAndCreate(t *testing.T) {
	st, fsys := newState(t), newPlain()
	a, ea := shared(t, st, fsys)
	old, _ := a.attrFor(ea, "/a/f")
	a.handles.gens.forget(ea.id, ea.tok, "/a/f") // REMOVE
	a.handles.gens.forget(ea.id, ea.tok, "/a/f") // CREATE
	fresh, _ := a.attrFor(ea, "/a/f")

	b, eb := shared(t, st, fsys)
	if _, stt := b.attrOf(eb, "/a/f", old.obj); stt != StatusStale {
		t.Fatalf("the deleted object's handle = %v, want STALE", stt)
	}
	if _, stt := b.attrOf(eb, "/a/f", fresh.obj); stt != StatusOK {
		t.Fatalf("the new object's handle = %v, want OK", stt)
	}
	seen := map[objID]bool{old.obj: true, fresh.obj: true}
	for range 3 {
		b.handles.gens.forget(eb.id, eb.tok, "/a/f")
		o, _ := b.attrFor(eb, "/a/f")
		if seen[o.obj] {
			t.Fatal("the sequence restarted: a generation repeated across Servers")
		}
		seen[o.obj] = true
	}
}

// Re-exporting an id over another filesystem invalidates its handles below the
// root; the same filesystem keeps them, an uncomparable value fails closed.
func TestSharedStateReexportOverAnotherFilesystemIsStale(t *testing.T) {
	st, fsA := newState(t), newPlain()
	a, ea := shared(t, st, fsA)
	o, _ := a.attrFor(ea, "/a/f")

	same, es := shared(t, st, fsA)
	if _, stt := same.attrOf(es, "/a/f", o.obj); stt != StatusOK {
		t.Fatalf("same filesystem: %v, want OK", stt)
	}
	other, eo := shared(t, st, newPlain())
	if _, stt := other.attrOf(eo, "/a/f", o.obj); stt != StatusStale {
		t.Fatalf("another filesystem: %v, want STALE", stt)
	}

	// An uncomparable dynamic type is "different", never a panic.
	st2 := newState(t)
	un := plainFS{treeFS{dirs: map[string][]string{"/": {"a"}, "/a": {"f"}}}}
	c, ec := shared(t, st2, un)
	oc, _ := c.attrFor(ec, "/a/f")
	d, ed := shared(t, st2, un)
	if _, stt := d.attrOf(ed, "/a/f", oc.obj); stt == StatusOK {
		t.Fatal("an uncomparable filesystem kept its handle")
	}
}

// A flood of changes on one export of a shared table stales only that export.
func TestSharedStateFloodStalesOnlyItsExport(t *testing.T) {
	st := newState(t)
	fa, fb := newPlain(), newPlain()
	build := func() (*Server, *export, *export) {
		s, _ := New()
		if err := s.Export("/a", fa); err != nil {
			t.Fatal(err)
		}
		if err := s.Export("/b", fb); err != nil {
			t.Fatal(err)
		}
		if err := s.SetHandleState(st); err != nil {
			t.Fatal(err)
		}
		return s, s.byPath["/a"], s.byPath["/b"]
	}
	st.gens.max = 64
	s1, ea, eb := build()
	keep, _ := s1.attrFor(ea, "/a/f")
	own, _ := s1.attrFor(eb, "/a/f")
	s2, ea2, eb2 := build()
	for i := range 500 { // the flood happens on the NEXT Server, same table
		s2.handles.gens.forget(eb2.id, eb2.tok, "/x"+strconv.Itoa(i))
	}
	if _, stt := s2.attrOf(ea2, "/a/f", keep.obj); stt != StatusOK {
		t.Fatalf("the other export's handle = %v, want OK", stt)
	}
	if _, stt := s2.attrOf(eb2, "/a/f", own.obj); stt != StatusStale {
		t.Fatalf("the flooded export's handle = %v, want STALE", stt)
	}
	if n := len(st.gens.ex[eb2.id].m); n > 64 {
		t.Fatalf("the shared table holds %d entries, bound 64", n)
	}
}

// A Server with no shared state behaves as before: another Server with the same
// key answers STALE below the root, and the root survives.
func TestWithoutSharedStateABelowRootHandleIsStale(t *testing.T) {
	key, fsys := stateKey(t), newPlain()
	mk := func() (*Server, *export) {
		s, _ := New()
		s.Export("/", fsys)
		if err := s.SetHandleKey(key); err != nil {
			t.Fatal(err)
		}
		return s, s.byPath["/"]
	}
	a, ea := mk()
	f, _ := a.attrFor(ea, "/a/f")
	r, _ := a.attrFor(ea, "/")
	b, eb := mk()
	if a.handles.gens == b.handles.gens {
		t.Fatal("two Servers without a state share a table")
	}
	if _, stt := b.attrOf(eb, "/a/f", f.obj); stt != StatusStale {
		t.Fatalf("below-root handle without shared state = %v, want STALE", stt)
	}
	if _, stt := b.attrOf(eb, "/", r.obj); stt != StatusOK {
		t.Fatalf("root handle = %v, want OK", stt)
	}
}

func TestSetHandleStateRefusals(t *testing.T) {
	s, _ := New()
	if err := s.SetHandleState(nil); err != ErrHandleKey {
		t.Fatalf("nil state: %v", err)
	}
	if _, err := NewHandleState([]byte("short")); err != ErrHandleKey {
		t.Fatalf("short key: %v", err)
	}
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	_, err := NewHandleState(stateKey2(t))
	randRead = old
	if err == nil {
		t.Fatal("a state was drawn without entropy")
	}
	st := newState(t)
	s.started = true
	if err := s.SetHandleState(st); err != ErrServing {
		t.Fatalf("serving: %v", err)
	}
}

// Servers sharing a state mutate and read it from several goroutines (run under
// -race).
func TestSharedStateIsRaceFree(t *testing.T) {
	st, fsys := newState(t), newPlain()
	var wg sync.WaitGroup
	for i := range 4 {
		s, e := shared(t, st, fsys)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 300 {
				s.handles.gens.forget(e.id, e.tok, "/p"+strconv.Itoa(i*1000+j))
				s.attrFor(e, "/a/f")
				if j%100 == 0 {
					st.gens.bind(e.id, fsys)
				}
			}
		}()
	}
	wg.Wait()
}
