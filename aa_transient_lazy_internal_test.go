package nfs

import (
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// The lazy allocation of the table of failing objects: the first failure builds
// it, a later one reuses it without losing what is there.
//
// This file sorts first on purpose, and the test turns a nil-map panic into a
// failure: with a guard gone the first failure would otherwise crash the whole
// binary from another test, and no assertion would say what the guard is for.
func TestTransientLazyTableIsKept(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("the lazily allocated table was used before it existed: %v", r)
		}
	}()
	var tr transients
	if tr.failing(1, "/a") {
		t.Fatal("a first failure expired")
	}
	if tr.since == nil || tr.n.Load() != 1 {
		t.Fatal("the first failure did not build the table")
	}
	first := tr.since[transientKey{1, "/a"}]
	if first.first.IsZero() {
		t.Fatal("the first failure was not recorded")
	}
	if tr.failing(1, "/b") {
		t.Error("another object expired")
	}
	if tr.n.Load() != 2 || tr.since[transientKey{1, "/a"}] != first {
		t.Error("a later failure lost or changed an entry")
	}
}

// bothNilStatFS answers (nil, nil), which a buggy driver might.
type bothNilStatFS struct{ nopFS }

func (bothNilStatFS) Stat(string) (filesystem.Stat, error) { return nil, nil }

// A driver answering (nil, nil) is a server fault, not a nil dereference.
func TestAttrForNilStatIsAServerFault(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", bothNilStatFS{}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("a nil Stat reached a dereference: %v", r)
		}
	}()
	if _, st := s.attrFor(s.byPath["/a"], "/f"); st != StatusServerFault {
		t.Errorf("(nil, nil) Stat: %v, want server fault", st)
	}
}
