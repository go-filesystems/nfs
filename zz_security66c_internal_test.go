package nfs

import (
	"io/fs"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// g3FS: "/" and "/d" are directories ("/d" until a writer removes it),
// everything else a regular file; DeleteFile fails with JUKEBOX.
type g3FS struct {
	nopFS
	gone *bool
}

func (f g3FS) Stat(p string) (filesystem.Stat, error) {
	switch {
	case p == "/":
		return filesystem.NewStat(sIFDIR|0o755, 2, 0), nil
	case p == "/d" && *f.gone:
		return nil, fs.ErrNotExist
	case p == "/d":
		return filesystem.NewStat(sIFDIR|0o755, 2, 0), nil
	}
	return filesystem.NewStat(sIFREG|0o644, 1, 3), nil
}
func (g3FS) DeleteFile(string) error { return errProcFiles }

// Round 3, point 2: the `allowed` gate of mutablePrologue IS observable. A
// read-only caller's REMOVE on the victim's directory handle and name, once
// the directory is gone, is answered STALE (not a caller refusal). With the
// gate the victim's row stays; with the gate removed (Reached always set) the
// row is forgotten. The writer arm shows the test tells the two apart.
func TestSec66PrologueAllowedGateIsObservable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readOnly bool
		wantRows int64
	}{
		{"read-only caller leaves the row", true, 1},
		{"writer ends the run", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gone := false
			s, err := New()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Export("/a", g3FS{gone: &gone}); err != nil {
				t.Fatal(err)
			}
			e := s.byPath["/a"]
			e.ro = false
			e.allow = func(*rpc.Call) (bool, bool) { return true, !f1ReadOnly }
			d, st := s.attrFor(e, "/d")
			if st != StatusOK {
				t.Fatalf("attrFor /d: %v", st)
			}
			dir := s.handles.Handle(e.id, "/d", d.obj)
			clockAt(t, 19_900_000)
			remove := func() Status {
				a := xdr.NewEncoder(nil)
				a.Opaque(dir)
				a.String("n")
				return g1Run(t, s, procRemove, s.procRemove, a)
			}
			if got := remove(); got != StatusJukebox {
				t.Fatalf("victim: %v, want JUKEBOX", got)
			}
			if n := s.transientStat.n.Load(); n != 1 {
				t.Fatalf("rows after the victim's failure: %d, want 1", n)
			}
			gone = true
			f1ReadOnly = tc.readOnly
			got := remove()
			f1ReadOnly = false
			if got != StatusStale {
				t.Fatalf("second caller: %v, want STALE", got)
			}
			if n := s.transientStat.n.Load(); n != tc.wantRows {
				t.Errorf("rows after the second caller's STALE: %d, want %d", n, tc.wantRows)
			}
		})
	}
}
