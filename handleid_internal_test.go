package nfs

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

func idTestStore(t *testing.T) *handleStore {
	t.Helper()
	return newHandleStoreWith(bytes.Repeat([]byte{0x11}, HandleKeySize), 1)
}

// TestExportIDWithoutIdentityKeepsTheOldDerivation: an export that gives no
// identity has the id older versions derived, so a program that never uses
// ExportIdentity keeps its clients' handles; one that does gets another id, and
// no (path, identity) pair can be spelled as another.
func TestExportIDWithoutIdentityKeepsTheOldDerivation(t *testing.T) {
	s := idTestStore(t)
	old := binary.BigEndian.Uint64(s.hmacOf(domainExport, []byte("/x")))
	if got := s.exportID("/x", nil); got != old {
		t.Fatalf("exportID without identity = %x, want the previous derivation %x", got, old)
	}
	if got := s.exportID("/x", []byte{}); got != old {
		t.Fatalf("exportID with an empty identity = %x, want %x", got, old)
	}
	if s.exportID("/x", []byte("a")) == old {
		t.Fatal("an identity did not change the export id")
	}
	if s.exportID("/x", []byte("ab")) == s.exportID("/x", []byte("a")) {
		t.Fatal("two identities gave one export id")
	}
	if s.exportID("/xa", []byte("b")) == s.exportID("/x", []byte("ab")) {
		t.Fatal("(path, identity) pairs spelled alike gave one export id")
	}
}

// TestResolveOutcomes states each answer of Resolve on both sides of its checks.
func TestResolveOutcomes(t *testing.T) {
	s := idTestStore(t)
	obj := mkObjID(9, 4)
	h := s.Handle(1, "/a", obj)
	if k, got, stale, ok := s.Resolve(h); !ok || stale || k.path != "/a" || k.export != 1 || got != obj {
		t.Fatalf("Resolve of a known handle = (%v, %x, stale=%v, ok=%v)", k, got, stale, ok)
	}
	// One byte too long, with the MAC of the right prefix: not a handle.
	if _, _, stale, ok := s.Resolve(append(bytes.Clone(h), 0)); ok || stale {
		t.Fatalf("Resolve of an over-long handle = (stale=%v, ok=%v), want a refusal", stale, ok)
	}
	if _, _, stale, ok := s.Resolve(h[:handleSize-1]); ok || stale {
		t.Fatalf("Resolve of a short handle = (stale=%v, ok=%v), want a refusal", stale, ok)
	}
	// Minted under this key by another store, never seen by this one: authentic,
	// unknown, so stale with the export it names and the object it carries.
	other := idTestStore(t)
	h2 := other.Handle(1, "/never-seen", obj)
	k, got, stale, ok := s.Resolve(h2)
	if ok || !stale || k.export != 1 || got != obj {
		t.Fatalf("Resolve of an authentic unknown handle = (%v, %x, stale=%v, ok=%v), want stale with the export", k, got, stale, ok)
	}
	if _, found := s.lookupID(idOf(h2)); found {
		t.Fatal("lookupID found an id this store never learned")
	}
	if _, found := s.lookupID(idOf(h)); !found {
		t.Fatal("lookupID did not find an id this store learned")
	}
}

// TestRenameOntoItselfKeepsHandles: RENAME of a name to itself is a no-op for
// the driver, and must not drop the handle of the object it names.
func TestRenameOntoItselfKeepsHandles(t *testing.T) {
	s := idTestStore(t)
	h := s.Handle(1, "/a", mkObjID(5, 1))
	s.rename(1, "/a", "/a", false, mkObjID(5, 1), true)
	if k, _, stale, ok := s.Resolve(h); !ok || stale || k.path != "/a" {
		t.Fatalf("Resolve after a rename onto itself = (%v, stale=%v, ok=%v)", k, stale, ok)
	}
}

// TestRenameOfAFileLeavesPathsBelowItAlone: only a directory takes what is
// under it along.
func TestRenameOfAFileLeavesPathsBelowItAlone(t *testing.T) {
	s := idTestStore(t)
	f := s.Handle(1, "/f", mkObjID(5, 1))
	below := s.Handle(1, "/f/x", mkObjID(6, 1))
	s.rename(1, "/f", "/g", false, mkObjID(5, 1), true)
	if k, _, _, ok := s.Resolve(f); !ok || k.path != "/g" {
		t.Fatalf("the renamed file's handle names %q (ok=%v), want /g", k.path, ok)
	}
	if k, _, _, ok := s.Resolve(below); !ok || k.path != "/f/x" {
		t.Fatalf("a path below a renamed FILE moved to %q (ok=%v)", k.path, ok)
	}
	// A directory does take it along.
	d := s.Handle(1, "/d", mkObjID(7, 1))
	in := s.Handle(1, "/d/y", mkObjID(8, 1))
	s.rename(1, "/d", "/e", true, mkObjID(7, 1), true)
	if k, _, _, ok := s.Resolve(d); !ok || k.path != "/e" {
		t.Fatalf("the renamed directory's handle names %q, want /e", k.path)
	}
	if k, _, _, ok := s.Resolve(in); !ok || k.path != "/e/y" {
		t.Fatalf("a descendant's handle names %q, want /e/y", k.path)
	}
}

// TestRenameMovesOnlyTheObjectItself: a path holds rows of objects that were
// deleted as well as the live one, in any order, and a RENAME moves the live
// object's row alone. A dead row is dropped; it never ends up naming the
// object that took its place (review of the first version, where the last row
// carried its generation onto the moved path).
func TestRenameMovesOnlyTheObjectItself(t *testing.T) {
	for _, order := range []string{"dead first", "live first"} {
		for _, dir := range []bool{false, true} {
			s := idTestStore(t)
			dead, live := mkObjID(5, 1), mkObjID(5, 2)
			var dh, lh []byte
			if order == "dead first" {
				dh = s.Handle(1, "/f", dead)
				lh = s.Handle(1, "/f", live)
			} else {
				lh = s.Handle(1, "/f", live)
				dh = s.Handle(1, "/f", dead)
			}
			s.rename(1, "/f", "/g", dir, live, true)
			if k, _, _, ok := s.Resolve(lh); !ok || k.path != "/g" {
				t.Fatalf("%s dir=%v: the live handle names %q (ok=%v), want /g", order, dir, k.path, ok)
			}
			if k, _, stale, ok := s.Resolve(dh); ok || !stale {
				t.Fatalf("%s dir=%v: the dead handle still resolves to %q (stale=%v, ok=%v)", order, dir, k.path, stale, ok)
			}
			// Without the object (its Stat failed) nothing is carried at all.
			s.rename(1, "/g", "/h", dir, objID{}, false)
			if _, _, stale, ok := s.Resolve(lh); ok || !stale {
				t.Fatalf("%s dir=%v: a rename of an unknown object kept a handle (stale=%v, ok=%v)", order, dir, stale, ok)
			}
		}
	}
}

// TestGenTableKeepsEveryPathApart: generations are keyed by the whole path, so
// no number of distinct paths below the bound shares one, and a path's value
// moves with its object.
func TestGenTableKeepsEveryPathApart(t *testing.T) {
	s := idTestStore(t)
	g := &s.gens
	seen := make(map[uint64]string)
	for i := range 200000 {
		p := "/d/" + string(rune('a'+i%26)) + "/" + strconv.Itoa(i)
		v := g.get(1, p)
		if o, dup := seen[v]; dup {
			t.Fatalf("%s and %s share generation %d", p, o, v)
		}
		seen[v] = p
	}
	if g.get(1, "/d/a/0") != g.get(1, "/d/a/0") {
		t.Fatal("a path's generation is not stable")
	}
	if g.get(1, "/x") == g.get(2, "/x") {
		t.Fatal("two exports share a path's generation")
	}
	// A file's value follows it; what it replaces is gone; the old name starts over.
	a, b := g.get(1, "/a"), g.get(1, "/b")
	g.move(1, "/a", "/b", false)
	if g.get(1, "/b") != a || a == b {
		t.Fatal("the moved file lost its generation or took the replaced file's")
	}
	if g.get(1, "/a") == a {
		t.Fatal("the vacated path kept the mover's generation")
	}
	// A directory takes everything below it; the destination subtree is replaced.
	x, y := g.get(1, "/d1/x"), g.get(1, "/d2/y")
	g.move(1, "/d1", "/d2", true)
	if g.get(1, "/d2/x") != x || g.get(1, "/d2/y") == y || g.get(1, "/d1/x") == x {
		t.Fatal("a directory rename did not carry its subtree and replace the target's")
	}
	g.forget(1, "/d2/x")
	if g.get(1, "/d2/x") == x {
		t.Fatal("a forgotten path kept its generation")
	}
}

// TestGenTableBoundFailsClosed: at the bound one entry is dropped to make
// room, its handle goes stale, and a value is never given twice, so eviction
// cannot make a handle name another object.
func TestGenTableBoundFailsClosed(t *testing.T) {
	s := idTestStore(t)
	g := &s.gens
	g.max = 8
	first := make(map[string]uint64)
	for i := range 8 {
		p := "/p" + strconv.Itoa(i)
		first[p] = g.get(1, p)
	}
	g.get(1, "/extra")
	if len(g.m) != 8 {
		t.Fatalf("table holds %d entries, want the bound 8", len(g.m))
	}
	// Read the table directly: a get of the evicted path would evict another.
	gone := ""
	for p, v := range first {
		if g.salt+g.m[genKey{1, p}] != v {
			if gone != "" {
				t.Fatalf("both %s and %s lost their generation, want only the one evicted", gone, p)
			}
			gone = p
		}
	}
	if gone == "" {
		t.Fatal("no entry was evicted")
	}
	if g.get(1, gone) == first[gone] {
		t.Fatal("the evicted path came back with its old generation")
	}
}

// TestLearnAgainAfterTheObjectMoved: a row that moved with its object still
// carries the id of the path it came from. Learning that path again for the
// same object (a hard link back to it) finds the row and re-homes it.
func TestLearnAgainAfterTheObjectMoved(t *testing.T) {
	s := idTestStore(t)
	obj := mkObjID(5, 1)
	h := s.Handle(1, "/a", obj)
	s.rename(1, "/a", "/b", false, obj, true)
	if k, _, _, ok := s.Resolve(h); !ok || k.path != "/b" {
		t.Fatalf("after the rename the handle names %q (ok=%v), want /b", k.path, ok)
	}
	if again := s.Handle(1, "/a", obj); !bytes.Equal(again, h) {
		t.Fatal("the same object at its first path gave another handle")
	}
	if k, _, _, ok := s.Resolve(h); !ok || k.path != "/a" {
		t.Fatalf("after learning it again the handle names %q (ok=%v), want /a", k.path, ok)
	}
}

// TestRenameOfADirectoryDropsRowsBelowItsDestination: whatever the table holds
// at or below the destination names objects that the RENAME replaced.
func TestRenameOfADirectoryDropsRowsBelowItsDestination(t *testing.T) {
	s := idTestStore(t)
	old := s.Handle(1, "/e/x", mkObjID(9, 1))
	s.Handle(1, "/d", mkObjID(7, 1))
	s.rename(1, "/d", "/e", true, mkObjID(7, 1), true)
	if _, _, stale, ok := s.Resolve(old); ok || !stale {
		t.Fatalf("a row below the destination survived (stale=%v, ok=%v)", stale, ok)
	}
}

// TestAttrOfPassesADriverErrorThrough: only a missing object is STALE; any
// other Stat failure is the driver's error, not a verdict on the handle.
func TestAttrOfPassesADriverErrorThrough(t *testing.T) {
	s, _ := New()
	s.Export("/", nilStatFS{})
	if _, st := s.attrOf(s.byPath["/"], "/x", objID{}); st != StatusServerFault {
		t.Fatalf("attrOf on a driver fault = %v, want %v", st, StatusServerFault)
	}
}

// TestObjectOfMixesTheBirthTime: the birth time, when the driver has one, is
// part of the id, and its absence is not: the same path with another birth
// time is another object, with none it is the server's own generation alone.
func TestObjectOfMixesTheBirthTime(t *testing.T) {
	s, _ := New()
	s.Export("/", nilStatFS{})
	e := s.byPath["/"]
	at := func(sec int64) filesystem.FileTimes {
		return filesystem.FileTimes{Btime: filesystem.NewTimestamp(time.Unix(sec, 0), time.Second)}
	}
	plain := s.objectOf(e, "/a", 0, filesystem.FileTimes{}, false)
	if got := s.objectOf(e, "/a", 0, filesystem.FileTimes{}, true); got != plain {
		t.Fatal("times without a birth time changed the id")
	}
	one := s.objectOf(e, "/a", 0, at(1), true)
	if one == plain {
		t.Fatal("a birth time did not change the id")
	}
	if again := s.objectOf(e, "/a", 0, at(1), true); again != one {
		t.Fatal("the same birth time gave another id")
	}
	if two := s.objectOf(e, "/a", 0, at(2), true); two == one {
		t.Fatal("another birth time gave the same id")
	}
}

// TestGenTableRenameOfAFileLeavesPathsBelowItAlone: a file has nothing below
// it, so only a directory's rename carries the generations of its subtree.
func TestGenTableRenameOfAFileLeavesPathsBelowItAlone(t *testing.T) {
	s := idTestStore(t)
	g := &s.gens
	below := g.get(1, "/f/x")
	f := g.get(1, "/f")
	g.move(1, "/f", "/g", false)
	if got := g.get(1, "/g"); got != f {
		t.Fatalf("the file's generation did not follow it: %x, want %x", got, f)
	}
	if got := g.get(1, "/f/x"); got != below {
		t.Fatal("a rename of a file moved a path below it")
	}
}

// TestUnlinkTakesTheRowOutOfThePathIndex: one of two rows under a path leaves
// the other, and the last one leaves no entry.
func TestUnlinkTakesTheRowOutOfThePathIndex(t *testing.T) {
	s := idTestStore(t)
	s.Handle(1, "/f", mkObjID(5, 1))
	s.Handle(1, "/f", mkObjID(5, 2))
	k := handleKey{1, "/f"}
	s.mu.Lock()
	defer s.mu.Unlock()
	first, second := s.byPath[k][0], s.byPath[k][1]
	s.unlink(first)
	if rows := s.byPath[k]; len(rows) != 1 || rows[0] != second {
		t.Fatalf("after one unlink the path holds %d rows, want only the second", len(rows))
	}
	s.unlink(second)
	if _, there := s.byPath[k]; there {
		t.Fatal("the path keeps an entry with no row")
	}
}
