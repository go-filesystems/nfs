package nfs

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// g1FS: "/" is a directory, everything else a regular file; Rename and Link
// fail with descriptor exhaustion (JUKEBOX from statusFor, no window of its
// own).
type g1FS struct{ nopFS }

func (g1FS) Stat(p string) (filesystem.Stat, error) {
	if p == "/" {
		return filesystem.NewStat(sIFDIR|0o755, 2, 0), nil
	}
	return filesystem.NewStat(sIFREG|0o644, 1, 3), nil
}
func (g1FS) Rename(string, string) error { return errProcFiles }
func (g1FS) Link(string, string) error   { return errProcFiles }

func g1Server(t *testing.T) (s *Server, dir, file []byte) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", g1FS{}); err != nil {
		t.Fatal(err)
	}
	e := s.byPath["/a"]
	e.ro = false
	e.allow = func(*rpc.Call) (bool, bool) { return true, !f1ReadOnly }
	d, st := s.attrFor(e, "/")
	if st != StatusOK {
		t.Fatalf("attrFor /: %v", st)
	}
	f, st := s.attrFor(e, "/f")
	if st != StatusOK {
		t.Fatalf("attrFor /f: %v", st)
	}
	return s, s.handles.Handle(e.id, "/", d.obj), s.handles.Handle(e.id, "/f", f.obj)
}

func g1Run(t *testing.T, s *Server, proc uint32, p rpc.Proc, args *xdr.Encoder) Status {
	t.Helper()
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: proc, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	if rs := s.jukeboxBounded(p)(c); rs != rpc.StatusSuccess || len(res.Bytes()) < 4 {
		t.Fatalf("rpc status %v, %d bytes", rs, len(res.Bytes()))
	}
	return Status(binary.BigEndian.Uint32(res.Bytes()))
}

func g1Rename(t *testing.T, s *Server, fromDir []byte, from string, toDir []byte, to string) Status {
	a := xdr.NewEncoder(nil)
	a.Opaque(fromDir)
	a.String(from)
	a.Opaque(toDir)
	a.String(to)
	return g1Run(t, s, procRename, s.procRename, a)
}

func g1Link(t *testing.T, s *Server, file, dir []byte, name string) Status {
	a := xdr.NewEncoder(nil)
	a.Opaque(file)
	a.Opaque(dir)
	a.String(name)
	return g1Run(t, s, procLink, s.procLink, a)
}

// victimLoop runs the victim every 5 s for 400 s, the attacker (read-only)
// every 25 s, and returns how many IO the victim saw.
func victimLoop(t *testing.T, base int64, victim func() Status, attacker func() Status, wantAttacker Status) int {
	t.Helper()
	now := clockAt(t, base)
	ios := 0
	for i := 0; i < 80; i++ {
		if attacker != nil && i%5 == 4 {
			f1ReadOnly = true
			st := attacker()
			f1ReadOnly = false
			if st != wantAttacker {
				t.Fatalf("attacker: %v, want %v", st, wantAttacker)
			}
		}
		switch got := victim(); got {
		case StatusIO:
			ios++
		case StatusJukebox:
		default:
			t.Fatalf("victim: %v", got)
		}
		*now = now.Add(5 * time.Second)
	}
	return ios
}

func TestSec66RenameControl(t *testing.T) {
	s, dir, _ := g1Server(t)
	if ios := victimLoop(t, 19_000_000, func() Status { return g1Rename(t, s, dir, "a", dir, "b") }, nil, 0); ios == 0 {
		t.Fatal("control: no IO in 400 s")
	}
}

// A read-only caller ends the victim's RENAME run with a second diropargs3
// that is refused before mutablePrologue (the write-permission check).
func TestSec66RenameSecondArgRefusalEndsVictimsRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		toFH func(dir []byte) []byte
		to   string
		want Status
	}{
		{"empty to-name", func(d []byte) []byte { return d }, "", StatusInval},
		{"long to-name", func(d []byte) []byte { return d }, strings.Repeat("x", nameMax+1), StatusNameTooLong},
		{"garbage to-handle", func(d []byte) []byte { return []byte("garbage-handle-0") }, "b", StatusBadHandle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir, _ := g1Server(t)
			ios := victimLoop(t, 19_100_000,
				func() Status { return g1Rename(t, s, dir, "a", dir, "b") },
				func() Status { return g1Rename(t, s, dir, "a", tc.toFH(dir), tc.to) }, tc.want)
			if ios == 0 {
				t.Errorf("REPRODUCED: the victim's RENAME stayed in JUKEBOX for 400 s")
			}
		})
	}
}

func TestSec66LinkControl(t *testing.T) {
	s, dir, file := g1Server(t)
	if ios := victimLoop(t, 19_200_000, func() Status { return g1Link(t, s, file, dir, "l") }, nil, 0); ios == 0 {
		t.Fatal("control: no IO in 400 s")
	}
}

// The same for LINK: the link name is not part of who (the first 12 bytes
// after the file handle are the length and head of the directory handle).
func TestSec66LinkNameRefusalEndsVictimsRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		link string
		want Status
	}{
		{"empty name", "", StatusInval},
		{"long name", strings.Repeat("x", nameMax+1), StatusNameTooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, dir, file := g1Server(t)
			ios := victimLoop(t, 19_300_000,
				func() Status { return g1Link(t, s, file, dir, "l") },
				func() Status { return g1Link(t, s, file, dir, tc.link) }, tc.want)
			if ios == 0 {
				t.Errorf("REPRODUCED: the victim's LINK stayed in JUKEBOX for 400 s")
			}
		})
	}
}
