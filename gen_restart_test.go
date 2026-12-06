package nfs

import (
	"strconv"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// durableFS is a tree whose objects keep an identity across Servers, the way a
// host directory does: gens[path] is the generation of the object now there,
// and replacing an object changes it.
type durableFS struct {
	treeFS
	gens map[string]uint64
}

func (f durableFS) Identity(p string) (uint64, uint64, error) {
	ino, _, _ := f.treeFS.Identity(p)
	return ino, f.gens[p] + 1, nil
}

func restartTree() map[string][]string {
	return map[string][]string{"/": {"a"}, "/a": {"f"}}
}

// A handle taken before a Server is rebuilt resolves after it, on a driver
// with an Identifier.
func TestHandleSurvivesARestartWithAnIdentifier(t *testing.T) {
	fs := durableFS{treeFS: treeFS{dirs: restartTree()}, gens: map[string]uint64{}}
	b, e, id := twinOf(t, fs, "/a/f")
	p, ok := b.rediscover(e, id)
	if !ok || p != "/a/f" {
		t.Fatalf("rediscover after a restart = (%q, %v)", p, ok)
	}
	a, st := b.attrFor(e, "/a/f")
	if st != StatusOK {
		t.Fatal(st)
	}
	if _, st := b.attrOf(e, "/a/f", a.obj); st != StatusOK {
		t.Fatalf("attrOf = %v", st)
	}
}

// An object removed and created again under the same name while the server was
// down is a different object: its old handle is STALE after the restart.
func TestRemoveThenCreateIsStaleAcrossARestart(t *testing.T) {
	fs := durableFS{treeFS: treeFS{dirs: restartTree()}, gens: map[string]uint64{}}
	key, _ := NewHandleKey()
	a, _ := New()
	a.Export("/", fs)
	a.SetHandleKey(key)
	old, st := a.attrFor(a.byPath["/"], "/a/f")
	if st != StatusOK {
		t.Fatal(st)
	}
	h := a.handles.Handle(a.byPath["/"].id, "/a/f", old.obj)
	fs.gens["/a/f"]++ // the name now holds another object
	b, _ := New()
	b.Export("/", fs)
	b.SetHandleKey(key)
	e := b.byPath["/"]
	if _, ok := b.rediscover(e, idOf(h)); ok {
		t.Fatal("the old handle was found on the object that replaced it")
	}
	if _, st := b.attrOf(e, "/a/f", old.obj); st != StatusStale {
		t.Fatalf("attrOf of the replaced object = %v, want STALE", st)
	}
}

// A driver with no Identifier keeps no handle across a restart: it fails
// closed, never onto another object.
func TestHandleFailsClosedAcrossARestartWithoutAnIdentifier(t *testing.T) {
	var fs filesystem.Filesystem = struct{ filesystem.Filesystem }{treeFS{dirs: restartTree()}}
	b, e, id := twinOf(t, fs, "/a/f")
	if _, ok := b.rediscover(e, id); ok {
		t.Fatal("a handle of a previous Server resolved without a driver identity")
	}
}

// Reading is free: a client that only reads a huge tree of one export changes
// no handle of any export, write handles included. (nfs#59 review: the table
// used to insert on every read and evict at random, so such a walk made
// another export's handles STALE.)
func TestReadOnlyWalkStalesNoHandle(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/a", "/b"} {
		if err := s.Export(p, nopFS{}); err != nil {
			t.Fatal(err)
		}
	}
	ea, eb := s.byPath["/a"], s.byPath["/b"]
	const n = 1000
	objs := make([]objID, n)
	for i := range objs {
		p := "/open/" + strconv.Itoa(i)
		if i%2 == 0 {
			s.handles.gens.forget(ea.id, ea.tok, p) // a path the server wrote
		}
		a, st := s.attrFor(ea, p)
		if st != StatusOK {
			t.Fatal(st)
		}
		objs[i] = a.obj
	}
	for i := range 300000 {
		if _, st := s.attrFor(eb, "/tree/"+strconv.Itoa(i)); st != StatusOK {
			t.Fatal(st)
		}
	}
	for i := range objs {
		if _, st := s.attrOf(ea, "/open/"+strconv.Itoa(i), objs[i]); st != StatusOK {
			t.Fatalf("handle %d went %v after a read-only walk of another export", i, st)
		}
	}
	// Binding gives each export its table; the walk stores nothing in either.
	if len(s.handles.gens.ex[eb.id].m) != 0 || len(s.handles.gens.ex[ea.id].m) != n/2 {
		t.Fatal("the walk left entries in the generation table")
	}
}

// The ancestor index lists a stored path under every directory above it, "/"
// included even for a top-level name, and holds no empty set once the path is
// gone.
func TestGenTableAncestorIndexShape(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("the ancestor index is missing a set it should have allocated: %v", r)
		}
	}()
	x := &genExport{m: map[string]uint64{}, under: map[string]map[string]struct{}{}}
	x.put("/a", 1)
	x.put("/d/e/f", 2)
	for _, c := range []struct{ dir, path string }{{"/", "/a"}, {"/", "/d/e/f"}, {"/d", "/d/e/f"}, {"/d/e", "/d/e/f"}} {
		if _, ok := x.under[c.dir][c.path]; !ok {
			t.Errorf("%q is not indexed under %q", c.path, c.dir)
		}
	}
	if _, ok := x.under[""]; ok {
		t.Error("an entry was indexed under the empty path")
	}
	x.del("/missing")
	x.del("/a")
	x.del("/d/e/f")
	if len(x.m) != 0 || len(x.under) != 0 {
		t.Errorf("after deleting everything: %d entries, %d index sets", len(x.m), len(x.under))
	}
}

// The lazy allocations of the table are asserted by what they leave, not left
// to a nil-map crash: a missing one is a named failure here.
func TestGenTableLazyAllocation(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a lazy allocation of the generation table is missing: %v", r)
		}
	}()
	var g genTable
	g.init(1)
	a := g.of(10) // allocates the export map and the export's table
	if a == nil {
		t.Fatal("of returned no table for a new export")
	}
	if g.ex == nil || a.m == nil || a.under == nil {
		t.Fatal("of left the export map or the export's maps unallocated")
	}
	if g.of(10) != a {
		t.Fatal("of returned another table for the same export")
	}
	if b := g.of(11); b == a || len(g.ex) != 2 {
		t.Fatalf("a second export shares the first's table: %d tables", len(g.ex))
	}
	a.put("/d/f", 1) // allocates the index set of /d
	a.put("/d/g", 2) // reuses it
	if set := a.under["/d"]; len(set) != 2 {
		t.Fatalf("the index set of /d holds %d paths, want 2", len(set))
	}
}

// Mutations are bounded per export: a flood of them on one export fails that
// export closed and leaves every other export's handles alone.
func TestMutationFloodStalesOnlyItsExport(t *testing.T) {
	s, _ := New()
	for _, p := range []string{"/a", "/b"} {
		s.Export(p, nopFS{})
	}
	ea, eb := s.byPath["/a"], s.byPath["/b"]
	s.handles.gens.max = 64
	a, _ := s.attrFor(ea, "/keep")
	own, _ := s.attrFor(eb, "/mine")
	for i := range 500 {
		s.handles.gens.forget(eb.id, eb.tok, "/f"+strconv.Itoa(i))
	}
	if _, st := s.attrOf(ea, "/keep", a.obj); st != StatusOK {
		t.Fatalf("another export's handle = %v", st)
	}
	if _, st := s.attrOf(eb, "/mine", own.obj); st != StatusStale {
		t.Fatalf("the flooded export kept a handle taken before the bound: %v", st)
	}
}
