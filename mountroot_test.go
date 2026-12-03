package nfs_test

import (
	"errors"
	"sync/atomic"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs"
)

// rootGoneFS fails Stat of "/" once armed, as a filesystem whose backing store
// went away would.
type rootGoneFS struct {
	*memFS
	gone atomic.Bool
}

func (f *rootGoneFS) Stat(path string) (filesystem.Stat, error) {
	if path == "/" && f.gone.Load() {
		return nil, errors.New("root unavailable")
	}
	return f.memFS.Stat(path)
}

const mountErrIO = 5

// TestAMountWhoseRootCannotBeReadAnswersIO: the root handle carries the root's
// identity, so a root that cannot be read cannot be mounted; the client is told
// MNT3ERR_IO rather than given a handle.
func TestAMountWhoseRootCannotBeReadAnswersIO(t *testing.T) {
	fs := &rootGoneFS{memFS: fixture()}
	addr := serve(t, func(s *nfs.Server) {
		if err := s.Export("/", fs, nfs.ReadWrite()); err != nil {
			t.Fatal(err)
		}
	})
	w := dial(t, addr)
	if st := w.mntStatus("/"); st != 0 {
		t.Fatalf("MNT of a readable root = %d, want 0", st)
	}
	fs.gone.Store(true)
	if st := w.mntStatus("/"); st != mountErrIO {
		t.Fatalf("MNT of an unreadable root = %d, want MNT3ERR_IO (%d)", st, mountErrIO)
	}
}
