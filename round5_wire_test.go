package nfs_test

import (
	"io/fs"
	"sync/atomic"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs"
)

// deniedStatFS is a driver whose Stat of "/f" is refused while *deny is set,
// and which counts the renames that reach it.
type deniedStatFS struct {
	idCap
	deny    *atomic.Bool
	renames *atomic.Int32
}

func (f deniedStatFS) Stat(p string) (filesystem.Stat, error) {
	if f.deny.Load() && p == "/f" {
		return nil, fs.ErrPermission
	}
	return f.idCap.Stat(p)
}

func (f deniedStatFS) Rename(a, b string) error {
	f.renames.Add(1)
	return f.idCap.Rename(a, b)
}

// Any refusal to read the moved object, not only a transient one, is answered
// before the driver renames: the handles of an object whose identity is not
// known are never moved on a guess.
func TestRenameOfAnObjectThatCannotBeReadIsRefusedBeforeTheDriver(t *testing.T) {
	var deny atomic.Bool
	var renames atomic.Int32
	m := fixture()
	d := deniedStatFS{idCap{&capFS{memFS: m}}, &deny, &renames}
	c1, _, root := twoClients(t, d)
	fh := c1.createFile(root, "f")

	deny.Store(true)
	if st := c1.renameIn(root, "f", "g"); st != nfs.StatusAccess {
		t.Fatalf("RENAME of an unreadable object = %v, want ACCES", st)
	}
	if n := renames.Load(); n != 0 {
		t.Fatalf("the driver renamed %d times", n)
	}
	deny.Store(false)
	if st := c1.renameIn(root, "f", "g"); st != nfs.StatusOK {
		t.Fatalf("RENAME once it can be read: %v", st)
	}
	if st := c1.getattr(fh); st != nfs.StatusOK {
		t.Fatalf("the handle of the renamed object = %v, want OK", st)
	}
}

// LOOKUP in a handle that names a file answers NFS3ERR_NOTDIR (RFC 1813 §3.3.3).
func TestLookupInAFileHandleIsNotDir(t *testing.T) {
	m := fixture()
	c1, _, root := twoClients(t, idCap{&capFS{memFS: m}})
	fh := c1.createFile(root, "f")
	if _, st := c1.lookup(fh, "x"); st != nfs.StatusNotDir {
		t.Errorf("LOOKUP under a file = %v, want NOTDIR", st)
	}
	if _, st := c1.lookup(root, "f"); st != nfs.StatusOK {
		t.Errorf("LOOKUP under a directory = %v, want OK", st)
	}
}
