package nfs_test

import (
	"bytes"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	nfs "github.com/go-filesystems/nfs"
)

// stateServer serves fs at "/" read-write under the shared state st.
func stateServer(t *testing.T, st *nfs.HandleState, fs filesystem.Filesystem) *wire {
	t.Helper()
	addr := serve(t, func(s *nfs.Server) {
		if err := s.Export("/", fs, nfs.ReadWrite()); err != nil {
			t.Fatal(err)
		}
		if err := s.SetHandleState(st); err != nil {
			t.Fatal(err)
		}
	})
	return dial(t, addr)
}

func sec67State(t *testing.T) *nfs.HandleState {
	t.Helper()
	key, err := nfs.NewHandleKey()
	if err != nil {
		t.Fatal(err)
	}
	st, err := nfs.NewHandleState(key)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// F1: a handle of pre-existing /hello.txt; the file is renamed away and another
// PRE-EXISTING file is renamed onto the name (both carry the base generation).
// On the Server that did it the handle follows the object. On the next Server
// sharing the state, the handle must be STALE or still the original object.
func TestSec67RenameSwapAliasesAcrossSwap(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			m := fixture()
			secret := []byte("OTHER FILE: must not be reachable through the old handle")
			m.add("/other.txt", 0o100600, secret, 11)
			fs := k.wrap(m)
			st := sec67State(t)
			a := stateServer(t, st, fs)
			root := a.mount("/")
			old, s := a.lookup(root, "hello.txt")
			if s != nfs.StatusOK {
				t.Fatal(s)
			}
			if s := a.renameIn(root, "hello.txt", "hello.old"); s != nfs.StatusOK {
				t.Fatal(s)
			}
			if s := a.renameIn(root, "other.txt", "hello.txt"); s != nfs.StatusOK {
				t.Fatal(s)
			}
			// Control: the Server that made the changes follows the object.
			if got := a.readAll(old, 128); !bytes.Equal(got, []byte("hello, nfs\n")) {
				t.Fatalf("control, same Server: %q", got)
			}

			b := stateServer(t, st, fs) // the swap
			got, _, s := b.read(old, 0, 128)
			t.Logf("next Server: READ(old) = %v %q", s, got)
			if s == nfs.StatusOK && bytes.Equal(got, secret) {
				t.Errorf("ALIAS: the old handle reads ANOTHER object on the next Server")
			}
			if n, s := b.write(old, 0, []byte("PWNED")); s == nfs.StatusOK {
				now, _ := m.ReadFile("/hello.txt")
				t.Errorf("ALIAS: WRITE(old) = %d OK on the next Server; /hello.txt (former other.txt) = %q", n, now)
			}
		})
	}
}

// F2: the overlap of a swap. The next Server is built over ANOTHER filesystem
// under the same export name (bind bumps the epoch) while the old one still
// serves; a handle the old Server mints after that must not resolve on the new.
func TestSec67HandleMintedDuringOverlapAliasesOtherFilesystem(t *testing.T) {
	for _, k := range driverKinds {
		t.Run(k.name, func(t *testing.T) {
			st := sec67State(t)
			a := stateServer(t, st, k.wrap(fixture()))
			rootA := a.mount("/")
			before, _ := a.lookup(rootA, "hello.txt")

			second := newMemFS()
			secret := []byte("another image's file")
			second.add("/hello.txt", 0o100600, secret, 7)
			b := stateServer(t, st, k.wrap(second)) // built while A still serves

			// The pre-bind handle fails closed, as the PR promises.
			if _, _, s := b.read(before, 0, 64); s != nfs.StatusStale {
				t.Errorf("pre-bind handle on B = %v, want STALE", s)
			}
			// A still serves the OLD filesystem: its client looks the name up again.
			during, s := a.lookup(rootA, "hello.txt")
			// A is no longer the binding of the export: it answers STALE to
			// every handle, the root included, so nothing it mints can alias.
			if s != nfs.StatusStale {
				t.Fatalf("LOOKUP on A during overlap = %v, want STALE", s)
			}
			if _, _, s := a.read(before, 0, 64); s != nfs.StatusStale {
				t.Errorf("READ on A during overlap = %v, want STALE", s)
			}
			got, _, s := b.read(during, 0, 64)
			t.Logf("B: READ(handle minted by A for the OLD filesystem) = %v %q", s, got)
			if s == nfs.StatusOK {
				t.Errorf("ALIAS: a handle minted for the old filesystem reads the new one: %q", got)
			}
			if _, s := b.write(during, 0, []byte("PWNED")); s == nfs.StatusOK {
				now, _ := second.ReadFile("/hello.txt")
				t.Errorf("ALIAS: WRITE lands in the other filesystem: %q", now)
			}
		})
	}
}
