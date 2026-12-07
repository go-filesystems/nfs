package nfs

import (
	"io/fs"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
)

// g2FS is g1FS with one more object, "/gone", that a writer removes.
type g2FS struct {
	nopFS
	gone *bool
}

func (f g2FS) Stat(p string) (filesystem.Stat, error) {
	switch {
	case p == "/":
		return filesystem.NewStat(sIFDIR|0o755, 2, 0), nil
	case p == "/gone" && *f.gone:
		return nil, fs.ErrNotExist
	case p == "/gone":
		return filesystem.NewStat(sIFDIR|0o755, 2, 0), nil
	}
	return filesystem.NewStat(sIFREG|0o644, 1, 3), nil
}
func (g2FS) Link(string, string) error { return errProcFiles }

// Round 2, S4. LINK sets Reached at the SOURCE check (nfswrite.go:795), then
// mutablePrologue answers the link directory's attrOf status (nfswrite.go:472)
// before mayWrite. who is the first 12 bytes after the file handle: the length
// word, the magic and the top half of the export id, the same for every handle
// of the export. A read-only caller holding the handle of any object of the
// export that has since been removed ends the victim's LINK run with STALE.
func TestSec66LinkStaleDirHandleEndsVictimsRun(t *testing.T) {
	gone := false
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", g2FS{gone: &gone}); err != nil {
		t.Fatal(err)
	}
	e := s.byPath["/a"]
	e.ro = false
	e.allow = func(*rpc.Call) (bool, bool) { return true, !f1ReadOnly }
	attr := func(p string) fattr {
		a, st := s.attrFor(e, p)
		if st != StatusOK {
			t.Fatalf("attrFor %s: %v", p, st)
		}
		return a
	}
	dir := s.handles.Handle(e.id, "/", attr("/").obj)
	file := s.handles.Handle(e.id, "/f", attr("/f").obj)
	// The attacker looked "/gone" up while it existed (read access is enough).
	old := s.handles.Handle(e.id, "/gone", attr("/gone").obj)
	gone = true // a writer removed it since

	ios := victimLoop(t, 19_400_000,
		func() Status { return g1Link(t, s, file, dir, "l") },
		func() Status { return g1Link(t, s, file, old, "x") }, StatusStale)
	if ios == 0 {
		t.Errorf("REPRODUCED: the victim's LINK stayed in JUKEBOX for 400 s")
	}
}
