package nfs

import (
	"encoding/binary"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

type rvFS struct {
	nopFS
	fail *bool
}

func (rvFS) Stat(p string) (filesystem.Stat, error) {
	if p == "/" {
		return filesystem.NewStat(sIFDIR|0o755, 0, 3), nil
	}
	return filesystem.NewStat(sIFREG|0o644, 1, 3), nil
}

func (f rvFS) Rename(string, string) error {
	if *f.fail {
		return errProcFiles
	}
	return nil
}

func (f rvFS) Link(string, string) error {
	if *f.fail {
		return errProcFiles
	}
	return nil
}

var rvReadOnly bool

func rvServer(t *testing.T, fail *bool) (*Server, []byte, []byte) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", rvFS{fail: fail}); err != nil {
		t.Fatal(err)
	}
	e := s.byPath["/a"]
	e.ro = false
	e.allow = func(*rpc.Call) (bool, bool) { return true, !rvReadOnly }
	r, st := s.attrFor(e, "/")
	if st != StatusOK {
		t.Fatalf("attrFor /: %v", st)
	}
	f, st := s.attrFor(e, "/f")
	if st != StatusOK {
		t.Fatalf("attrFor /f: %v", st)
	}
	return s, s.handles.Handle(e.id, "/", r.obj), s.handles.Handle(e.id, "/f", f.obj)
}

func rvCall(t *testing.T, s *Server, proc uint32, p rpc.Proc, args *xdr.Encoder) Status {
	t.Helper()
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: proc, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	if rs := s.jukeboxBounded(p)(c); rs != rpc.StatusSuccess || len(res.Bytes()) < 4 {
		t.Fatalf("rpc status %v", rs)
	}
	return Status(binary.BigEndian.Uint32(res.Bytes()))
}

func rvRename(t *testing.T, s *Server, dir []byte, from, to string) Status {
	a := xdr.NewEncoder(nil)
	a.Opaque(dir)
	a.String(from)
	a.Opaque(dir)
	a.String(to)
	return rvCall(t, s, procRename, s.procRename, a)
}

func rvLink(t *testing.T, s *Server, file, dir []byte, name string) Status {
	a := xdr.NewEncoder(nil)
	a.Opaque(file)
	a.Opaque(dir)
	a.String(name)
	return rvCall(t, s, procLink, s.procLink, a)
}

func rvRun(t *testing.T, victim func() Status, attacker func() Status, wantAttacker Status) {
	t.Helper()
	ios := 0
	for i := 0; i < 80; i++ {
		*rvNow = rvNow.Add(5 * time.Second)
		if attacker != nil && i%5 == 4 {
			rvReadOnly = true
			st := attacker()
			rvReadOnly = false
			if st != wantAttacker {
				t.Fatalf("attacker %v want %v", st, wantAttacker)
			}
		}
		got := victim()
		if got == StatusIO {
			ios++
		} else if got != StatusJukebox {
			t.Fatalf("victim %v", got)
		}
	}
	if ios == 0 {
		t.Errorf("victim stayed in JUKEBOX for 400 s")
	}
}

var rvNow *time.Time

func TestReviewerRenameControl(t *testing.T) {
	fail := true
	s, root, _ := rvServer(t, &fail)
	rvNow = clockAt(t, 19_000_000)
	rvRun(t, func() Status { return rvRename(t, s, root, "a", "b") }, nil, 0)
}

func TestReviewerRenameBadToNameEndsVictimRun(t *testing.T) {
	fail := true
	s, root, _ := rvServer(t, &fail)
	rvNow = clockAt(t, 19_100_000)
	rvRun(t, func() Status { return rvRename(t, s, root, "a", "b") },
		func() Status { return rvRename(t, s, root, "a", "") }, StatusInval)
}

func TestReviewerLinkControl(t *testing.T) {
	fail := true
	s, root, f := rvServer(t, &fail)
	rvNow = clockAt(t, 19_200_000)
	rvRun(t, func() Status { return rvLink(t, s, f, root, "n") }, nil, 0)
}

func TestReviewerLinkBadNameEndsVictimRun(t *testing.T) {
	fail := true
	s, root, f := rvServer(t, &fail)
	rvNow = clockAt(t, 19_300_000)
	rvRun(t, func() Status { return rvLink(t, s, f, root, "n") },
		func() Status { return rvLink(t, s, f, root, "") }, StatusInval)
}
