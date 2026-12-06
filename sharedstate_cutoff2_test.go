package nfs_test

import (
	"bytes"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	nfs "github.com/go-filesystems/nfs"
)

// idle builds a Server on st publishing fs at path, and never serves it.
func idle(t *testing.T, st *nfs.HandleState, path string, fs filesystem.Filesystem) *nfs.Server {
	t.Helper()
	s, err := nfs.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export(path, fs, nfs.ReadWrite()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	return s
}

// recreate removes hello.txt and creates it again with other contents, through
// the wire, and returns the secret now stored there.
func recreate(t *testing.T, w *wire, root []byte) []byte {
	t.Helper()
	if s := w.removeName(12, root, "hello.txt"); s != nfs.StatusOK {
		t.Fatalf("REMOVE: %v", s)
	}
	nh := w.createFile(root, "hello.txt")
	secret := []byte("NEW FILE of another owner")
	if _, s := w.write(nh, 0, secret); s != nfs.StatusOK {
		t.Fatalf("WRITE new: %v", s)
	}
	return secret
}

// N1: a Server that binds the export id to another filesystem and NEVER serves
// (a validated-then-discarded configuration, or the next Server during the
// overlap). The live Server is cut off; what it mints afterwards must still be
// protected against REMOVE + CREATE at the same path.
func TestSec67bCutOffLiveServerLosesRemoveCreateProtection(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			st := sec67State(t)
			a := stateServer(t, st, k.wrap(fixture()))
			root := a.mount("/")
			pre, _ := a.lookup(root, "hello.txt")

			_ = idle(t, st, "/", k.wrap(newMemFS())) // captures the binding, never serves

			_, _, s := a.read(pre, 0, 64)
			t.Logf("live Server, handle minted before the idle bind: %v", s)
			h, s := a.lookup(root, "hello.txt") // the client looks it up again
			if s != nfs.StatusOK {
				// A cut-off Server answers STALE for every handle, the root
				// included: nothing it could mint is trustworthy.
				if s != nfs.StatusStale {
					t.Fatalf("LOOKUP after cut-off: %v, want STALE", s)
				}
				return
			}
			secret := recreate(t, a, root)
			got, _, s := a.read(h, 0, 64)
			t.Logf("live Server: READ(handle of the REMOVED file) = %v %q", s, got)
			if s == nfs.StatusOK && bytes.Equal(got, secret) {
				t.Errorf("ALIAS: the handle of a removed file reads the file created at its path")
			}
			if _, s := a.write(h, 0, []byte("PWNED")); s == nfs.StatusOK {
				t.Errorf("ALIAS: WRITE through the handle of a removed file lands in the new file")
			}
		})
	}
}

// Control for N1: without the idle Server the handle is STALE.
func TestSec67bControlRemoveCreateIsStale(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			st := sec67State(t)
			a := stateServer(t, st, k.wrap(fixture()))
			root := a.mount("/")
			h, _ := a.lookup(root, "hello.txt")
			recreate(t, a, root)
			if _, _, s := a.read(h, 0, 64); s != nfs.StatusStale {
				t.Errorf("control: READ = %v, want STALE", s)
			}
		})
	}
}

// N2: Prune called with a Server that does not publish an export another LIVE
// Server of the state still serves (two Servers with different export sets, or
// the overlap of a reload). The history of the live export is dropped: a handle
// that was STALE (its file removed and created again) must not come back.
func TestSec67bPruneOfLiveExportResurrectsStaleHandle(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			st := sec67State(t)
			a := stateServer(t, st, k.wrap(fixture()))
			root := a.mount("/")
			h, _ := a.lookup(root, "hello.txt")
			secret := recreate(t, a, root)
			if _, _, s := a.read(h, 0, 64); s != nfs.StatusStale {
				t.Fatalf("control before Prune: %v, want STALE", s)
			}
			other := idle(t, st, "/other", k.wrap(newMemFS()))
			n := st.Prune(other)
			got, _, s := a.read(h, 0, 64)
			t.Logf("Prune dropped %d; live Server: READ(stale handle) = %v %q", n, s, got)
			if s == nfs.StatusOK && bytes.Equal(got, secret) {
				t.Errorf("ALIAS: Prune resurrected a STALE handle onto the file created at its path")
			}
			// And from now on nothing the live Server does is recorded.
			// The pruned binding is no longer current: every handle, the root
			// included, is STALE.
			if _, s := a.lookup(root, "hello.txt"); s != nfs.StatusStale {
				t.Errorf("LOOKUP on a pruned binding = %v, want STALE", s)
			}
			if _, _, s := a.read(h, 0, 64); s != nfs.StatusStale {
				t.Errorf("READ of the stale handle after Prune = %v, want STALE", s)
			}
		})
	}
}

// N3: Prune, then the same export id published again (same filesystem and
// another one): every earlier handle below the root must be STALE on the new
// Server, including across REMOVE + CREATE done before the prune.
func TestSec67bPruneThenRebind(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := fixture()
			fs := k.wrap(m)
			st := sec67State(t)
			a := stateServer(t, st, fs)
			root := a.mount("/")
			h, _ := a.lookup(root, "hello.txt")
			secret := recreate(t, a, root)
			live, _ := a.lookup(root, "hello.txt")
			st.Prune(idle(t, st, "/other", k.wrap(newMemFS())))

			b := stateServer(t, st, fs) // same filesystem, published again
			got, _, s := b.read(h, 0, 64)
			t.Logf("rebind same fs: READ(removed file's handle) = %v; READ(live handle) = %v", s, func() nfs.Status { _, _, s := b.read(live, 0, 64); return s }())
			if s == nfs.StatusOK && bytes.Equal(got, secret) {
				t.Errorf("ALIAS: after Prune + rebind the removed file's handle reads the new file")
			}
			second := newMemFS()
			second.add("/hello.txt", 0o100600, []byte("other image"), 7)
			c := stateServer(t, st, k.wrap(second))
			for name, hh := range map[string][]byte{"removed": h, "live": live} {
				if got, _, s := c.read(hh, 0, 64); s == nfs.StatusOK && k.name != "identifier" {
					t.Errorf("ALIAS: %s handle reads the other filesystem after Prune + rebind: %q", name, got)
				}
			}
		})
	}
}

// N4: a three-step swap (a -> t, c -> a, t -> c) and a nested directory swap;
// the next Server must never hand one object for another.
func TestSec67bRenameChainsAcrossSwap(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := newMemFS()
			as, cs := []byte("AAAA contents"), []byte("CCCC contents")
			m.add("/a", 0o100600, as, 41)
			m.add("/c", 0o100600, cs, 42)
			m.add("/d1", 0o040755, nil, 50)
			m.add("/d1/sub", 0o040755, nil, 51)
			m.add("/d1/sub/f", 0o100600, []byte("d1 deep"), 52)
			m.add("/d2", 0o040755, nil, 60)
			m.add("/d2/sub", 0o040755, nil, 61)
			m.add("/d2/sub/f", 0o100600, []byte("d2 deep"), 62)
			fs := k.wrap(m)
			st := sec67State(t)
			a := stateServer(t, st, fs)
			root := a.mount("/")
			ha, _ := a.lookup(root, "a")
			hc, _ := a.lookup(root, "c")
			d1, _ := a.lookup(root, "d1")
			sub, _ := a.lookup(d1, "sub")
			hf, s := a.lookup(sub, "f")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			for _, r := range [][2]string{{"a", "t"}, {"c", "a"}, {"t", "c"}, {"d1", "dt"}, {"d2", "d1"}, {"dt", "d2"}} {
				if s := a.renameIn(root, r[0], r[1]); s != nfs.StatusOK {
					t.Fatalf("RENAME %v: %v", r, s)
				}
			}
			// Control on the renaming Server.
			if got := a.readAll(ha, 64); !bytes.Equal(got, as) {
				t.Errorf("same Server: handle of a reads %q", got)
			}
			if got := a.readAll(hf, 64); !bytes.Equal(got, []byte("d1 deep")) {
				t.Errorf("same Server: handle of d1/sub/f reads %q", got)
			}
			b := stateServer(t, st, fs)
			for _, c := range []struct {
				name string
				h    []byte
				want []byte
			}{{"a", ha, as}, {"c", hc, cs}, {"d1/sub/f", hf, []byte("d1 deep")}, {"d1/sub", sub, nil}} {
				if c.want == nil {
					// a directory handle: look f up below it
					fh, s := b.lookup(c.h, "f")
					if s == nfs.StatusOK {
						if got := b.readAll(fh, 64); !bytes.Equal(got, []byte("d1 deep")) {
							t.Errorf("ALIAS: old handle of %s leads to %q on the next Server", c.name, got)
						}
					}
					continue
				}
				got, _, s := b.read(c.h, 0, 64)
				t.Logf("next Server: %s = %v", c.name, s)
				if s == nfs.StatusOK && !bytes.Equal(got, c.want) {
					t.Errorf("ALIAS: old handle of %s reads %q on the next Server", c.name, got)
				}
			}
		})
	}
}
