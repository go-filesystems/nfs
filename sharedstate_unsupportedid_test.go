package nfs_test

import (
	"bytes"
	"errors"
	"testing"

	nfs "github.com/go-filesystems/nfs"
)

// unsupportedID implements nfs.Identifier but never gives an identity: the
// server falls back to its generation table for every object.
type unsupportedID struct{ *capFS }

func (unsupportedID) Identity(string) (uint64, uint64, error) {
	return 0, 0, errors.ErrUnsupported
}

// A RENAME on a driver whose Identifier answers ErrUnsupported moves the
// object's generation: the moved object's own handle must still resolve on the
// same Server, and the handle of what was at the destination must not.
func TestRenameWithUnsupportedIdentifierKeepsOwnHandle(t *testing.T) {
	m := newMemFS()
	m.add("/a", 0o100600, []byte("AAAA"), 41)
	m.add("/b", 0o100600, []byte("BBBB"), 42)
	st := sec67State(t)
	a := stateServer(t, st, unsupportedID{&capFS{memFS: m}})
	root := a.mount("/")
	ha, s := a.lookup(root, "a")
	if s != nfs.StatusOK {
		t.Fatal(s)
	}
	hb, _ := a.lookup(root, "b")
	if s := a.renameIn(root, "a", "b"); s != nfs.StatusOK {
		t.Fatalf("RENAME: %v", s)
	}
	if got, _, s := a.read(ha, 0, 64); s != nfs.StatusOK || !bytes.Equal(got, []byte("AAAA")) {
		t.Errorf("the moved object's handle = %v %q, want OK AAAA", s, got)
	}
	if got, _, s := a.read(hb, 0, 64); s == nfs.StatusOK {
		t.Errorf("the replaced file's handle still reads %q", got)
	}
}
