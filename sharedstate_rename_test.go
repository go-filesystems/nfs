package nfs_test

import (
	"bytes"
	"sync"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs"
)

// stateAddr serves fs at "/" read-write under the shared state st and returns
// the address, for tests that need several connections to one Server.
func stateAddr(t *testing.T, st *nfs.HandleState, fs filesystem.Filesystem) string {
	t.Helper()
	return serve(t, func(s *nfs.Server) {
		if err := s.Export("/", fs, nfs.ReadWrite()); err != nil {
			t.Fatal(err)
		}
		if err := s.SetHandleState(st); err != nil {
			t.Fatal(err)
		}
	})
}

// A handle of a file under a directory that is renamed away, with another
// pre-existing directory renamed onto the name: on the next Server sharing the
// state the old handle must be STALE or still the original object, never the
// file of the same name in the other directory.
func TestSharedStateDirRenameSwapDoesNotAlias(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := fixture()
			secret := []byte("OTHER DIR FILE: must not be reachable")
			m.add("/dir2", 0o040755, nil, 20)
			m.add("/dir2/nested.bin", 0o100600, secret, 21)
			fs := k.wrap(m)
			st := sec67State(t)
			a := stateServer(t, st, fs)
			root := a.mount("/")
			dir, s := a.lookup(root, "dir")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			old, s := a.lookup(dir, "nested.bin")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			want := a.readAll(old, 16)
			if s := a.renameIn(root, "dir", "dir.old"); s != nfs.StatusOK {
				t.Fatal(s)
			}
			if s := a.renameIn(root, "dir2", "dir"); s != nfs.StatusOK {
				t.Fatal(s)
			}
			// Control: on the Server that did it the handle follows its object.
			if got := a.readAll(old, 16); !bytes.Equal(got, want) {
				t.Fatalf("control, same Server: %q, want %q", got, want)
			}
			b := stateServer(t, st, fs)
			got, _, s := b.read(old, 0, 128)
			if s == nfs.StatusOK && bytes.Equal(got, secret) {
				t.Errorf("ALIAS: the handle of dir/nested.bin reads dir2/nested.bin on the next Server")
			}
			if _, s := b.write(old, 0, []byte("PWNED")); s == nfs.StatusOK {
				now, _ := m.ReadFile("/dir/nested.bin")
				if bytes.HasPrefix(now, []byte("PWNED")) {
					t.Errorf("ALIAS: WRITE through the old handle landed in the other file")
				}
			}
		})
	}
}

// A file renamed OVER another: the replaced file's handle on the next Server
// must not resolve to the file that took its name.
func TestSharedStateRenameOverDoesNotAlias(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := fixture()
			victim := []byte("victim contents")
			m.add("/victim.txt", 0o100600, victim, 12)
			fs := k.wrap(m)
			st := sec67State(t)
			a := stateServer(t, st, fs)
			root := a.mount("/")
			old, s := a.lookup(root, "victim.txt")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			if s := a.renameIn(root, "hello.txt", "victim.txt"); s != nfs.StatusOK {
				t.Fatal(s)
			}
			// On the Server that did it the replaced object is gone.
			if _, _, s := a.read(old, 0, 64); s == nfs.StatusOK {
				t.Errorf("the replaced file's handle still reads on the Server that replaced it")
			}
			b := stateServer(t, st, fs)
			got, _, s := b.read(old, 0, 64)
			if s == nfs.StatusOK && bytes.Equal(got, []byte("hello, nfs\n")) {
				t.Errorf("ALIAS: the replaced file's handle reads the file that took its name")
			}
		})
	}
}

// Two Servers on one filesystem and one state, one of them swapping two files
// by RENAME while both read through handles taken beforehand: a handle must
// answer STALE or its own object, whatever the interleaving.
func TestSharedStateConcurrentRenameNeverAliases(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := newMemFS()
			xs := bytes.Repeat([]byte("X"), 64)
			ys := bytes.Repeat([]byte("Y"), 64)
			m.add("/x", 0o100600, xs, 31)
			m.add("/y", 0o100600, ys, 32)
			fs := k.wrap(m)
			st := sec67State(t)
			addrA, addrB := stateAddr(t, st, fs), stateAddr(t, st, fs)
			a, a2, b := dial(t, addrA), dial(t, addrA), dial(t, addrB)
			rootA, rootB := a.mount("/"), b.mount("/")
			hxA, s := a2.lookup(a2.mount("/"), "x")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			hxB, s := b.lookup(rootB, "x")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			const rounds = 150
			var wg sync.WaitGroup
			bad := make(chan string, 4*rounds)
			reader := func(w *wire, h []byte) {
				defer wg.Done()
				for range rounds {
					got, _, s := w.read(h, 0, 64)
					if s == nfs.StatusOK && !bytes.Equal(got, xs) {
						bad <- string(got)
					}
				}
			}
			swapper := func(w *wire, root []byte) {
				defer wg.Done()
				for range rounds {
					w.renameIn(root, "x", "t")
					w.renameIn(root, "y", "x")
					w.renameIn(root, "x", "y")
					w.renameIn(root, "t", "x")
				}
			}
			wg.Add(3)
			go swapper(a, rootA)
			go reader(b, hxB)
			go reader(a2, hxA)
			wg.Wait()
			close(bad)
			for got := range bad {
				t.Fatalf("ALIAS: the handle of x read %q", got)
			}
		})
	}
}
