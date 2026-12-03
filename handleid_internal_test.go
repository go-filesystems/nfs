package nfs

import (
	"bytes"
	"encoding/binary"
	"testing"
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
	s.rename(1, "/a", "/a", false)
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
	s.rename(1, "/f", "/g", false)
	if k, _, _, ok := s.Resolve(f); !ok || k.path != "/g" {
		t.Fatalf("the renamed file's handle names %q (ok=%v), want /g", k.path, ok)
	}
	if k, _, _, ok := s.Resolve(below); !ok || k.path != "/f/x" {
		t.Fatalf("a path below a renamed FILE moved to %q (ok=%v)", k.path, ok)
	}
	// A directory does take it along.
	d := s.Handle(1, "/d", mkObjID(7, 1))
	in := s.Handle(1, "/d/y", mkObjID(8, 1))
	s.rename(1, "/d", "/e", true)
	if k, _, _, ok := s.Resolve(d); !ok || k.path != "/e" {
		t.Fatalf("the renamed directory's handle names %q, want /e", k.path)
	}
	if k, _, _, ok := s.Resolve(in); !ok || k.path != "/e/y" {
		t.Fatalf("a descendant's handle names %q, want /e/y", k.path)
	}
}
