package nfs_test

// A file handle names an object (RFC 1813 §2.5). These tests state what a
// server whose handles carry an object identity answers: a handle whose object
// is gone is NFS3ERR_STALE (§2.6), whatever now sits at the same path, and an
// object that was only renamed keeps working under its old handle.
//
// Each scenario runs over the three kinds of driver the server meets: one that
// reports no identity (the server keeps a generation per path itself), one
// that implements nfs.Identifier, and one that reports an inode with a birth
// time.

import (
	"bytes"
	"errors"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs"
	"github.com/go-filesystems/nfs/xdr"
)

var errNotFound = errors.New("not found")

// idCap is a capFS that implements nfs.Identifier.
type idCap struct{ *capFS }

func (m idCap) Identity(path string) (uint64, uint64, error) {
	return idMemFS{m.memFS}.Identity(path)
}

// btimeCap is a capFS that reports a birth time with its inode.
type btimeCap struct{ *capFS }

func (m btimeCap) Times(path string) (filesystem.FileTimes, error) {
	_, gen, err := idMemFS{m.memFS}.Identity(path)
	if err != nil {
		return filesystem.FileTimes{}, errNotFound
	}
	return filesystem.FileTimes{
		Btime: filesystem.NewTimestamp(time.Unix(1_700_000_000, int64(gen)), time.Nanosecond),
	}, nil
}

// noBirthCap reports times, but no birth time: an inode alone must not be
// taken for an identity.
type noBirthCap struct{ *capFS }

func (m noBirthCap) Times(path string) (filesystem.FileTimes, error) {
	return filesystem.FileTimes{}, nil
}

type driverKind struct {
	name string
	wrap func(*memFS) filesystem.Filesystem
}

var driverKinds = []driverKind{
	{"no-identity", func(m *memFS) filesystem.Filesystem { return &capFS{memFS: m} }},
	{"identifier", func(m *memFS) filesystem.Filesystem { return idCap{&capFS{memFS: m}} }},
	{"birth-time", func(m *memFS) filesystem.Filesystem { return btimeCap{&capFS{memFS: m}} }},
	{"times-without-birth", func(m *memFS) filesystem.Filesystem { return noBirthCap{&capFS{memFS: m}} }},
}

// forEachDriver runs fn once per kind of driver, over a fresh fixture.
func forEachDriver(t *testing.T, fn func(t *testing.T, m *memFS, fs filesystem.Filesystem)) {
	t.Helper()
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := fixture()
			fn(t, m, k.wrap(m))
		})
	}
}

// twoClients serves fs at "/" read-write and connects two clients.
func twoClients(t *testing.T, fs filesystem.Filesystem) (c1, c2 *wire, root []byte) {
	t.Helper()
	addr := serve(t, func(s *nfs.Server) {
		if err := s.Export("/", fs, nfs.ReadWrite()); err != nil {
			t.Fatal(err)
		}
	})
	c1, c2 = dial(t, addr), dial(t, addr)
	return c1, c2, c1.mount("/")
}

// emptySattr encodes an sattr3 that sets nothing.
func emptySattr(e *xdr.Encoder) {
	e.Bool(false) // mode
	e.Bool(false) // uid
	e.Bool(false) // gid
	e.Bool(false) // size
	e.Uint32(0)   // atime: DONT_CHANGE
	e.Uint32(0)   // mtime: DONT_CHANGE
}

// createFile performs CREATE (UNCHECKED) and returns the new object's handle.
func (w *wire) createFile(dir []byte, name string) []byte {
	w.t.Helper()
	st, d := w.nfsCall(8, func(e *xdr.Encoder) {
		e.Opaque(dir)
		e.String(name)
		e.Uint32(0) // UNCHECKED
		emptySattr(e)
	})
	if st != nfs.StatusOK {
		w.t.Fatalf("CREATE %s: %v", name, st)
	}
	if w.mustU32(d) != 1 {
		w.t.Fatalf("CREATE %s returned no handle", name)
	}
	fh, err := d.Opaque()
	if err != nil {
		w.t.Fatalf("CREATE handle: %v", err)
	}
	return fh
}

// mkdirName performs MKDIR and returns the new directory's handle.
func (w *wire) mkdirName(dir []byte, name string) []byte {
	w.t.Helper()
	st, d := w.nfsCall(9, func(e *xdr.Encoder) {
		e.Opaque(dir)
		e.String(name)
		emptySattr(e)
	})
	if st != nfs.StatusOK {
		w.t.Fatalf("MKDIR %s: %v", name, st)
	}
	if w.mustU32(d) != 1 {
		w.t.Fatalf("MKDIR %s returned no handle", name)
	}
	fh, err := d.Opaque()
	if err != nil {
		w.t.Fatalf("MKDIR handle: %v", err)
	}
	return fh
}

// removeName performs REMOVE (proc 12) or RMDIR (proc 13).
func (w *wire) removeName(proc uint32, dir []byte, name string) nfs.Status {
	w.t.Helper()
	st, _ := w.nfsCall(proc, func(e *xdr.Encoder) {
		e.Opaque(dir)
		e.String(name)
	})
	return st
}

// renameIn performs RENAME within one directory.
func (w *wire) renameIn(dir []byte, from, to string) nfs.Status {
	w.t.Helper()
	return w.renameAcross(dir, from, dir, to)
}

// renameAcross performs RENAME between two directories.
func (w *wire) renameAcross(from []byte, fromName string, to []byte, toName string) nfs.Status {
	w.t.Helper()
	st, _ := w.nfsCall(14, func(e *xdr.Encoder) {
		e.Opaque(from)
		e.String(fromName)
		e.Opaque(to)
		e.String(toName)
	})
	return st
}

// truncateTo0 performs SETATTR size=0.
func (w *wire) truncateTo0(fh []byte) nfs.Status {
	w.t.Helper()
	st, _ := w.nfsCall(2, func(e *xdr.Encoder) {
		e.Opaque(fh)
		e.Bool(false) // mode
		e.Bool(false) // uid
		e.Bool(false) // gid
		e.Bool(true)  // size
		e.Uint64(0)
		e.Uint32(0)   // atime
		e.Uint32(0)   // mtime
		e.Bool(false) // no guard
	})
	return st
}

// fileidOf performs GETATTR and returns the fileid.
func (w *wire) fileidOf(fh []byte) (uint64, nfs.Status) {
	w.t.Helper()
	st, d := w.nfsCall(1, func(e *xdr.Encoder) { e.Opaque(fh) })
	if st != nfs.StatusOK {
		return 0, st
	}
	for range 5 { // type mode nlink uid gid
		w.mustU32(d)
	}
	w.mustU64(d) // size
	w.mustU64(d) // used
	w.mustU64(d) // rdev
	w.mustU64(d) // fsid
	return w.mustU64(d), st
}

// TestStaleHandleRemoveThenCreate: a client holds a handle for /hello.txt;
// another client removes the file and creates a new one under the same name.
// Every operation through the old handle is NFS3ERR_STALE and leaves the new
// file alone.
func TestStaleHandleRemoveThenCreate(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		old, st := c1.lookup(root, "hello.txt")
		if st != nfs.StatusOK {
			t.Fatalf("LOOKUP: %v", st)
		}
		if st := c2.removeName(12, root, "hello.txt"); st != nfs.StatusOK {
			t.Fatalf("REMOVE: %v", st)
		}
		fresh := c2.createFile(root, "hello.txt")
		content := []byte("second file content")
		if _, st := c2.write(fresh, 0, content); st != nfs.StatusOK {
			t.Fatalf("WRITE new file: %v", st)
		}

		if got, _, st := c1.read(old, 0, 64); st != nfs.StatusStale {
			t.Errorf("READ through the handle of a removed file = %v (%q), want STALE", st, got)
		}
		if _, st := c1.write(old, 0, []byte("late")); st != nfs.StatusStale {
			t.Errorf("WRITE through the handle of a removed file = %v, want STALE", st)
		}
		if st := c1.truncateTo0(old); st != nfs.StatusStale {
			t.Errorf("SETATTR through the handle of a removed file = %v, want STALE", st)
		}
		if st := c1.getattr(old); st != nfs.StatusStale {
			t.Errorf("GETATTR through the handle of a removed file = %v, want STALE", st)
		}
		if now, _ := m.ReadFile("/hello.txt"); !bytes.Equal(now, content) {
			t.Errorf("the new file holds %q, want %q", now, content)
		}
		// The handle of the new file is a different one, and works.
		if bytes.Equal(old, fresh) {
			t.Error("the new file was given the removed file's handle")
		}
		if got := c1.readAll(fresh, 64); !bytes.Equal(got, content) {
			t.Errorf("READ through the new handle = %q, want %q", got, content)
		}
	})
}

// TestStaleHandleRenameOver is the atomic-save pattern: write a temporary file
// and rename it over the target. The handle of the replaced file is STALE; the
// handle of the renamed file follows it to its new name.
func TestStaleHandleRenameOver(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		old, _ := c1.lookup(root, "hello.txt")
		tmp := c2.createFile(root, "tmp.new")
		replacement := []byte("replacement document")
		c2.write(tmp, 0, replacement)
		if st := c2.renameIn(root, "tmp.new", "hello.txt"); st != nfs.StatusOK {
			t.Fatalf("RENAME: %v", st)
		}

		if _, st := c1.write(old, 0, []byte("late")); st != nfs.StatusStale {
			t.Errorf("WRITE through the handle of a replaced file = %v, want STALE", st)
		}
		if _, _, st := c1.read(old, 0, 16); st != nfs.StatusStale {
			t.Errorf("READ through the handle of a replaced file = %v, want STALE", st)
		}
		if now, _ := m.ReadFile("/hello.txt"); !bytes.Equal(now, replacement) {
			t.Errorf("/hello.txt holds %q, want %q", now, replacement)
		}
		// The renamed object is the same object: its handle still works.
		if got := c2.readAll(tmp, 64); !bytes.Equal(got, replacement) {
			t.Errorf("READ through the handle of the renamed file = %q, want %q", got, replacement)
		}
	})
}

// TestStaleHandleRenameAwayThenCreate is log rotation, and the Linux client's
// own silly rename: the file is renamed away and a new one takes its name. The
// handle follows the object it was minted for, which now has another name; it
// never reaches the new file.
func TestStaleHandleRenameAwayThenCreate(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		old, _ := c1.lookup(root, "hello.txt")
		original, _ := m.ReadFile("/hello.txt")
		if st := c2.renameIn(root, "hello.txt", "hello.1"); st != nfs.StatusOK {
			t.Fatalf("RENAME: %v", st)
		}
		fresh := c2.createFile(root, "hello.txt")
		unrelated := []byte("unrelated new file")
		c2.write(fresh, 0, unrelated)

		if got := c1.readAll(old, 64); !bytes.Equal(got, original) {
			t.Errorf("READ through the old handle = %q, want the moved object's %q", got, original)
		}
		if n, st := c1.write(old, 0, []byte("OLD")); st != nfs.StatusOK || n != 3 {
			t.Fatalf("WRITE through the old handle = (%d, %v), want it to reach the moved object", n, st)
		}
		moved, _ := m.ReadFile("/hello.1")
		if !bytes.HasPrefix(moved, []byte("OLD")) {
			t.Errorf("/hello.1 = %q, want it to start with OLD", moved)
		}
		if now, _ := m.ReadFile("/hello.txt"); !bytes.Equal(now, unrelated) {
			t.Errorf("/hello.txt = %q, want the unrelated file %q untouched", now, unrelated)
		}
	})
}

// TestStaleHandleRenameKeepsHandles: a renamed object keeps its handle, and so
// does everything under a renamed directory.
func TestStaleHandleRenameKeepsHandles(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		dir, _ := c1.lookup(root, "dir")
		nested, st := c1.lookup(dir, "nested.bin")
		if st != nfs.StatusOK {
			t.Fatalf("LOOKUP nested.bin: %v", st)
		}
		file, _ := c1.lookup(root, "hello.txt")
		want := c1.readAll(nested, 1<<16)

		if st := c2.renameIn(root, "dir", "moved"); st != nfs.StatusOK {
			t.Fatalf("RENAME dir: %v", st)
		}
		if st := c2.renameIn(root, "hello.txt", "greeting.txt"); st != nfs.StatusOK {
			t.Fatalf("RENAME hello.txt: %v", st)
		}
		if got := c1.readAll(nested, 1<<16); !bytes.Equal(got, want) {
			t.Errorf("READ through a descendant's handle after its directory was renamed: %d bytes, want %d", len(got), len(want))
		}
		if st := c1.getattr(dir); st != nfs.StatusOK {
			t.Errorf("GETATTR through a renamed directory's handle = %v, want OK", st)
		}
		if got := c1.readAll(file, 64); len(got) == 0 {
			t.Error("READ through a renamed file's handle returned nothing")
		}
		// A new directory under the old name is a different object.
		c2.mkdirName(root, "dir")
		if st := c1.getattr(dir); st != nfs.StatusOK {
			t.Errorf("a new /dir took over the renamed directory's handle: GETATTR = %v, want OK (still the moved one)", st)
		}
		if id1, _ := c1.fileidOf(dir); id1 == 0 {
			t.Error("fileid of the moved directory is 0")
		}
	})
}

// TestStaleHandleSameExportPathOtherFilesystem is fileshare's shape: one handle
// key for the process, a new Server per configuration generation, each share
// exported at the same name. A handle from the first tree is presented to the
// second one.
func TestStaleHandleSameExportPathOtherFilesystem(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			key, _ := nfs.NewHandleKey()
			a := keyedServer(t, key, k.wrap(fixture()))
			old, st := a.lookup(a.mount("/"), "hello.txt")
			if st != nfs.StatusOK {
				t.Fatalf("LOOKUP: %v", st)
			}

			second := newMemFS()
			second.add("/hello.txt", 0o100600, []byte("another share's file"), 7)
			b := keyedServer(t, key, k.wrap(second))
			if got, _, st := b.read(old, 0, 64); st != nfs.StatusStale {
				t.Errorf("READ through a handle minted for another filesystem = %v (%q), want STALE", st, got)
			}
			if _, st := b.write(old, 0, []byte("late")); st != nfs.StatusStale {
				t.Errorf("WRITE through a handle minted for another filesystem = %v, want STALE", st)
			}
			if now, _ := second.ReadFile("/hello.txt"); !bytes.Equal(now, []byte("another share's file")) {
				t.Errorf("the other filesystem's file now holds %q", now)
			}
		})
	}
}

// TestStaleHandleTwoExportsStaySeparate is the control: two exports of one
// server holding the same path are told apart by the export id in the handle.
func TestStaleHandleTwoExportsStaySeparate(t *testing.T) {
	forEachDriver(t, func(t *testing.T, ma *memFS, fa filesystem.Filesystem) {
		mb := fixture()
		fb := driverKinds[0].wrap(mb)
		addr := serve(t, func(s *nfs.Server) {
			if err := s.Export("/a", fa, nfs.ReadWrite()); err != nil {
				t.Fatal(err)
			}
			if err := s.Export("/b", fb, nfs.ReadWrite()); err != nil {
				t.Fatal(err)
			}
		})
		c := dial(t, addr)
		ha, _ := c.lookup(c.mount("/a"), "hello.txt")
		hb, _ := c.lookup(c.mount("/b"), "hello.txt")
		if bytes.Equal(ha, hb) {
			t.Fatal("two exports gave one handle for the same path")
		}
		c.write(ha, 0, []byte("ONLY-A"))
		if got, _ := mb.ReadFile("/hello.txt"); bytes.HasPrefix(got, []byte("ONLY-A")) {
			t.Fatalf("a WRITE through export /a's handle reached export /b: %q", got)
		}
		if got, _ := ma.ReadFile("/hello.txt"); !bytes.HasPrefix(got, []byte("ONLY-A")) {
			t.Fatalf("a WRITE through export /a's handle did not reach /a: %q", got)
		}
	})
}

// TestStaleHandleExportIdentity: a share recreated under the same name is a
// different export when the caller says so with nfs.ExportIdentity, and the
// handles of the earlier one are refused even on a driver with no identity of
// its own.
func TestStaleHandleExportIdentity(t *testing.T) {
	key, _ := nfs.NewHandleKey()
	srv := func(ident []byte, fs filesystem.Filesystem) *wire {
		addr := serve(t, func(s *nfs.Server) {
			opts := []nfs.ExportOption{nfs.ReadWrite()}
			if ident != nil {
				opts = append(opts, nfs.ExportIdentity(ident))
			}
			if err := s.Export("/", fs, opts...); err != nil {
				t.Fatal(err)
			}
			if err := s.SetHandleKey(key); err != nil {
				t.Fatal(err)
			}
		})
		return dial(t, addr)
	}
	fs := idMemFS{fixture()}
	a := srv([]byte("share-1"), fs)
	old, _ := a.lookup(a.mount("/"), "hello.txt")
	rootA := a.mount("/")

	// The same identity: the same export, the same handles.
	same := srv([]byte("share-1"), fs)
	if got := same.mount("/"); !bytes.Equal(got, rootA) {
		t.Error("the same export identity gave another root handle")
	}
	if _, _, st := same.read(old, 0, 16); st != nfs.StatusOK {
		t.Errorf("READ on a Server with the same export identity = %v, want OK", st)
	}
	// Another identity: another export, whose handles differ and which refuses
	// the old one.
	other := srv([]byte("share-2"), fs)
	if got := other.mount("/"); bytes.Equal(got, rootA) {
		t.Error("another export identity gave the same root handle")
	}
	if _, _, st := other.read(old, 0, 16); st != nfs.StatusStale && st != nfs.StatusBadHandle {
		t.Errorf("READ through a handle of another export identity = %v, want STALE or BADHANDLE", st)
	}
	// No identity at all is the derivation older versions used.
	none := srv(nil, fs)
	if _, _, st := none.read(old, 0, 16); st == nfs.StatusOK {
		t.Error("a handle minted under an export identity was honoured by an export without one")
	}
}

// TestStaleHandlePreviousLayout: a handle of the previous layout, which carried
// no object id, answers NFS3ERR_STALE (the client looks the name up again), not
// BADHANDLE and never a read.
func TestStaleHandlePreviousLayout(t *testing.T) {
	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c, _, root := twoClients(t, fs)
		fh, _ := c.lookup(root, "hello.txt")
		old := bytes.Clone(fh)
		old[3] = 0x04 // the previous layout's magic
		if _, _, st := c.read(old, 0, 16); st != nfs.StatusStale {
			t.Errorf("READ through a previous-layout handle = %v, want STALE", st)
		}
		if st := c.getattr(old); st != nfs.StatusStale {
			t.Errorf("GETATTR through a previous-layout handle = %v, want STALE", st)
		}
		// Another magic is not a handle at all.
		bad := bytes.Clone(fh)
		bad[3] = 0x63
		if st := c.getattr(bad); st != nfs.StatusBadHandle {
			t.Errorf("GETATTR through an unknown layout = %v, want BADHANDLE", st)
		}
	})
}

// TestStaleHandleEveryProcedure presents a stale handle to every procedure
// that takes one, in each position it can take one in. The answer is
// NFS3ERR_STALE for all of them, and nothing is changed.
func TestStaleHandleEveryProcedure(t *testing.T) {
	type handles struct{ sf, sd, gf, root []byte }
	cases := []struct {
		name string
		proc uint32
		args func(h handles) func(*xdr.Encoder)
	}{
		{"GETATTR", 1, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf) }
		}},
		{"SETATTR", 2, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf); emptySattr(e); e.Bool(false) }
		}},
		{"LOOKUP", 3, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("x") }
		}},
		{"ACCESS", 4, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf); e.Uint32(0x3f) }
		}},
		{"READLINK", 5, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf) }
		}},
		{"READ", 6, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf); e.Uint64(0); e.Uint32(16) }
		}},
		{"WRITE", 7, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) {
				e.Opaque(h.sf)
				e.Uint64(0)
				e.Uint32(4)
				e.Uint32(2) // FILE_SYNC
				e.Opaque([]byte("late"))
			}
		}},
		{"CREATE", 8, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("n"); e.Uint32(0); emptySattr(e) }
		}},
		{"MKDIR", 9, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("n"); emptySattr(e) }
		}},
		{"SYMLINK", 10, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("n"); emptySattr(e); e.String("target") }
		}},
		{"MKNOD", 11, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("n"); e.Uint32(6); emptySattr(e) }
		}},
		{"REMOVE", 12, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("x") }
		}},
		{"RMDIR", 13, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("x") }
		}},
		{"RENAME from", 14, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.String("x"); e.Opaque(h.root); e.String("y") }
		}},
		{"RENAME to", 14, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.root); e.String("hello.txt"); e.Opaque(h.sd); e.String("y") }
		}},
		{"LINK file", 15, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf); e.Opaque(h.root); e.String("l") }
		}},
		{"LINK dir", 15, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.gf); e.Opaque(h.sd); e.String("l") }
		}},
		{"READDIR", 16, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sd); e.Uint64(0); e.Fixed(make([]byte, 8)); e.Uint32(4096) }
		}},
		{"READDIRPLUS", 17, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) {
				e.Opaque(h.sd)
				e.Uint64(0)
				e.Fixed(make([]byte, 8))
				e.Uint32(4096)
				e.Uint32(8192)
			}
		}},
		{"FSSTAT", 18, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf) }
		}},
		{"FSINFO", 19, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf) }
		}},
		{"PATHCONF", 20, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf) }
		}},
		{"COMMIT", 21, func(h handles) func(*xdr.Encoder) {
			return func(e *xdr.Encoder) { e.Opaque(h.sf); e.Uint64(0); e.Uint32(0) }
		}},
	}

	forEachDriver(t, func(t *testing.T, m *memFS, fs filesystem.Filesystem) {
		c1, c2, root := twoClients(t, fs)
		gf, _ := c1.lookup(root, "hello.txt")

		// A stale file handle: removed, then created again under its name.
		sf := c1.createFile(root, "f")
		if st := c2.removeName(12, root, "f"); st != nfs.StatusOK {
			t.Fatalf("REMOVE: %v", st)
		}
		c2.createFile(root, "f")
		// A stale directory handle, the same way.
		sd := c1.mkdirName(root, "d")
		if st := c2.removeName(13, root, "d"); st != nfs.StatusOK {
			t.Fatalf("RMDIR: %v", st)
		}
		c2.mkdirName(root, "d")
		h := handles{sf: sf, sd: sd, gf: gf, root: root}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if st, _ := c1.nfsCall(tc.proc, tc.args(h)); st != nfs.StatusStale {
					t.Errorf("%s through a stale handle = %v, want STALE", tc.name, st)
				}
			})
		}
		// None of it changed the tree.
		for _, p := range []string{"/n", "/y", "/l", "/d/n", "/d/y", "/d/l"} {
			if _, err := m.Stat(p); err == nil {
				t.Errorf("%s exists: a call through a stale handle changed the tree", p)
			}
		}
		if got, _ := m.ReadFile("/hello.txt"); !bytes.Equal(got, []byte("hello, nfs\n")) {
			t.Errorf("/hello.txt = %q after the stale calls", got)
		}
	})
}
