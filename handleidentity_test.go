package nfs_test

// Further statements about handles and object identity: a driver whose inode
// moves with the size of the file (FAT32 and exFAT number a file by its first
// cluster), a RENAME over paths that hold dead objects, generations kept per
// whole path, and a RENAME on one connection beside a WRITE on another.

import (
	"fmt"
	"sync"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs"
)

// sizeInodeFS reports an inode that changes with the size of the file, and is
// 0 for an empty one, as FAT32 and exFAT do with the first cluster. It does
// not implement nfs.InodeStability, nor nfs.Identifier.
type sizeInodeFS struct{ *capFS }

func (m sizeInodeFS) Stat(path string) (filesystem.Stat, error) {
	st, err := m.capFS.Stat(path)
	if err != nil {
		return nil, err
	}
	var ino uint64
	if st.Mode()&0o40000 == 0 && st.Size() > 0 {
		ino = 1000 + st.Size()
	}
	return memStat{mode: st.Mode(), size: st.Size(), inode: ino}, nil
}

// stableInodeFS is a sizeInodeFS that declares its inode stable, and keeps it so.
type stableInodeFS struct{ *capFS }

func (stableInodeFS) StableInodes() bool { return true }

var _ nfs.InodeStability = stableInodeFS{}

// TestHandleSurvivesAnInodeThatChangesWithSize is the first write on a FAT
// volume: CREATE, WRITE, WRITE, GETATTR through the handle CREATE returned,
// then a truncate to zero and a write again. The object is the same all along.
func TestHandleSurvivesAnInodeThatChangesWithSize(t *testing.T) {
	for name, wrap := range map[string]func(*memFS) filesystem.Filesystem{
		"unstable inode": func(m *memFS) filesystem.Filesystem { return sizeInodeFS{&capFS{memFS: m}} },
		"stable inode":   func(m *memFS) filesystem.Filesystem { return stableInodeFS{&capFS{memFS: m}} },
	} {
		t.Run(name, func(t *testing.T) {
			c1, _, root := twoClients(t, wrap(fixture()))
			fh := c1.createFile(root, "new.bin")
			if _, st := c1.write(fh, 0, []byte("first")); st != nfs.StatusOK {
				t.Fatalf("WRITE #1 = %v", st)
			}
			if _, st := c1.write(fh, 5, []byte("second")); st != nfs.StatusOK {
				t.Fatalf("WRITE #2 = %v", st)
			}
			if st := c1.getattr(fh); st != nfs.StatusOK {
				t.Fatalf("GETATTR = %v", st)
			}
			if got := c1.readAll(fh, 64); string(got) != "firstsecond" {
				t.Fatalf("READ = %q", got)
			}
			if st := c1.truncateTo0(fh); st != nfs.StatusOK {
				t.Fatalf("SETATTR size=0 = %v", st)
			}
			if _, st := c1.write(fh, 0, []byte("again")); st != nfs.StatusOK {
				t.Fatalf("WRITE after the truncate = %v", st)
			}
			if st := c1.getattr(fh); st != nfs.StatusOK {
				t.Fatalf("GETATTR after the truncate = %v", st)
			}
			// What was true of identity is still true: a new file under the
			// name is another object.
			if st := c1.removeName(12, root, "new.bin"); st != nfs.StatusOK {
				t.Fatalf("REMOVE = %v", st)
			}
			c1.createFile(root, "new.bin")
			if st := c1.getattr(fh); st != nfs.StatusStale {
				t.Fatalf("GETATTR through the handle of a removed file = %v, want STALE", st)
			}
		})
	}
}

// TestRenameCarriesOnlyTheLiveObject: a path holds the handles of objects that
// were deleted as well as the live one. After the file, or a directory above
// it, is renamed, the dead handles stay stale and the live one follows.
func TestRenameCarriesOnlyTheLiveObject(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		d := c1.mkdirName(root, "d")
		dead := c1.createFile(d, "f")
		if st := c2.removeName(12, d, "f"); st != nfs.StatusOK {
			t.Fatalf("REMOVE: %v", st)
		}
		live := c2.createFile(d, "f")
		c2.write(live, 0, []byte("live"))

		// The file itself is renamed.
		if st := c2.renameIn(d, "f", "g"); st != nfs.StatusOK {
			t.Fatalf("RENAME file: %v", st)
		}
		check := func(when string) {
			t.Helper()
			if st := c1.getattr(dead); st != nfs.StatusStale {
				t.Errorf("%s: GETATTR through the handle of the removed file = %v, want STALE", when, st)
			}
			if _, st := c1.write(dead, 0, []byte("x")); st != nfs.StatusStale {
				t.Errorf("%s: WRITE through the handle of the removed file = %v, want STALE", when, st)
			}
			if st := c1.getattr(live); st != nfs.StatusOK {
				t.Errorf("%s: GETATTR through the live handle = %v, want OK", when, st)
			}
		}
		check("file renamed")

		// The directory above it is renamed.
		if st := c2.renameIn(root, "d", "e"); st != nfs.StatusOK {
			t.Fatalf("RENAME directory: %v", st)
		}
		check("directory renamed")
		if got := c1.readAll(live, 16); string(got) != "live" {
			t.Errorf("READ through the live handle = %q", got)
		}
	})
}

// TestGenerationsAreKeptPerWholePath: with 3000 files looked up and 3000 more
// created, none of the first 3000 answers STALE. A generation shared by a hash
// of two paths made some of them go stale.
func TestGenerationsAreKeptPerWholePath(t *testing.T) {
	if testing.Short() {
		t.Skip("six thousand round trips")
	}
	c1, _, root := twoClients(t, &capFS{memFS: fixture()})
	const n = 3000
	first := make([][]byte, n)
	for i := range first {
		first[i] = c1.createFile(root, fmt.Sprintf("a%05d", i))
	}
	for i := range n {
		c1.createFile(root, fmt.Sprintf("b%05d", i))
	}
	stale := 0
	for _, fh := range first {
		if c1.getattr(fh) != nfs.StatusOK {
			stale++
		}
	}
	if stale != 0 {
		t.Fatalf("%d of the first %d files answered STALE after %d more were created", stale, n, n)
	}
}

// TestRenameBesideAWriteOnAnotherConnection: a WRITE on one connection through
// the handle of a file that another connection keeps renaming never answers
// STALE; the object is alive the whole time.
func TestRenameBesideAWriteOnAnotherConnection(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		fh := c1.createFile(root, "a")
		c1.write(fh, 0, []byte("x"))
		const rounds = 300
		var wg sync.WaitGroup
		bad := make(chan string, rounds*2)
		wg.Add(1)
		go func() {
			defer wg.Done()
			from, to := "a", "b"
			for range rounds {
				if st := c2.renameIn(root, from, to); st != nfs.StatusOK {
					bad <- fmt.Sprintf("RENAME %s to %s = %v", from, to, st)
					return
				}
				from, to = to, from
			}
		}()
		for range rounds {
			if _, st := c1.write(fh, 0, []byte("y")); st != nfs.StatusOK {
				bad <- fmt.Sprintf("WRITE = %v", st)
				break
			}
		}
		wg.Wait()
		close(bad)
		for msg := range bad {
			t.Error(msg)
		}
	})
}
