package nfs_test

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/go-filesystems/nfs"
)

// failingIdentityFS is a driver whose Identity can be made to fail, and which
// counts the renames that reach it.
type failingIdentityFS struct {
	idCap
	fail    *atomic.Bool
	renames *atomic.Int32
}

func (f failingIdentityFS) Identity(p string) (uint64, uint64, error) {
	// Only the moved file: the directories answer, so the guard under test (not
	// the check of the directories) is what answers JUKEBOX.
	if f.fail.Load() && p == "/f" {
		return 0, 0, errors.New("too many open files")
	}
	return f.idCap.Identity(p)
}

func (f failingIdentityFS) Rename(a, b string) error {
	f.renames.Add(1)
	return f.idCap.Rename(a, b)
}

// A RENAME of an object whose identity cannot be read right now is answered
// JUKEBOX BEFORE the driver is asked to rename: the rename would otherwise move
// the object while the server could not say which object it moved, and the
// handles of the moved object would be dropped, leaving a live object STALE for
// ever. Once the identity reads again the rename goes through and the handle
// follows the object.
func TestRenameOfAnObjectWithATransientIdentityIsRetried(t *testing.T) {
	var fail atomic.Bool
	var renames atomic.Int32
	m := fixture()
	fs := failingIdentityFS{idCap{&capFS{memFS: m}}, &fail, &renames}
	c1, _, root := twoClients(t, fs)
	fh := c1.createFile(root, "f")
	c1.write(fh, 0, []byte("data"))

	fail.Store(true)
	if st := c1.renameIn(root, "f", "g"); st != nfs.StatusJukebox {
		t.Fatalf("RENAME with an unreadable identity = %v, want JUKEBOX", st)
	}
	if n := renames.Load(); n != 0 {
		t.Fatalf("the driver renamed %d times before the server knew what it moved", n)
	}

	fail.Store(false)
	if st := c1.renameIn(root, "f", "g"); st != nfs.StatusOK {
		t.Fatalf("RENAME once the identity reads: %v", st)
	}
	if st := c1.getattr(fh); st != nfs.StatusOK {
		t.Fatalf("GETATTR through the handle of the renamed object = %v, want OK", st)
	}
}
