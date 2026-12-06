package nfs_test

import (
	"testing"

	nfs "github.com/go-filesystems/nfs"
)

// A is cut off by B (same export id, another filesystem) while it still
// serves its clients. A REMOVE then CREATE on A at the same name: the removed
// file's handle must be STALE on A, never the new file.
func TestReview2WireCutOffRemoveCreate(t *testing.T) {
	for _, cut := range []bool{false, true} {
		for _, k := range driverKinds {
			name := k.name
			if cut {
				name = "cut/" + name
			} else {
				name = "control/" + name
			}
			t.Run(name, func(t *testing.T) {
				st := sec67State(t)
				a := stateServer(t, st, k.wrap(fixture()))
				root := a.mount("/")
				old, s := a.lookup(root, "hello.txt")
				if s != nfs.StatusOK {
					t.Fatal(s)
				}
				if cut {
					_ = stateServer(t, st, k.wrap(newMemFS()))
					// A is cut off while its connection lives: it answers STALE
					// to every handle, the root and the old file included.
					if _, s := a.lookup(root, "hello.txt"); s != nfs.StatusStale {
						t.Errorf("LOOKUP on a cut-off Server = %v, want STALE", s)
					}
					if _, _, s := a.read(old, 0, 64); s != nfs.StatusStale {
						t.Errorf("READ on a cut-off Server = %v, want STALE", s)
					}
					if s := a.removeName(12, root, "hello.txt"); s != nfs.StatusStale {
						t.Errorf("REMOVE on a cut-off Server = %v, want STALE", s)
					}
					return
				}
				if s := a.removeName(12, root, "hello.txt"); s != nfs.StatusOK {
					t.Fatal(s)
				}
				fresh := a.createFile(root, "hello.txt")
				secret := []byte("NEW FILE OF ANOTHER USER")
				if _, s := a.write(fresh, 0, secret); s != nfs.StatusOK {
					t.Fatal(s)
				}
				got, _, s := a.read(old, 0, 64)
				if s != nfs.StatusStale {
					t.Errorf("control: READ(old) = %v %q, want STALE", s, got)
				}
			})
		}
	}
}
