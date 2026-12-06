package nfs

import (
	"encoding/binary"
	"math"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// f1FS is a regular file that stats fine and whose body cannot be read right
// now (descriptor exhaustion), so the WRITE fallback answers JUKEBOX from
// statusFor, a producer with no window of its own.
type f1FS struct {
	nopFS
	fail *bool
}

func (f1FS) Stat(string) (filesystem.Stat, error) {
	return filesystem.NewStat(sIFREG|0o644, 1, 3), nil
}

func (f f1FS) ReadFile(string) ([]byte, error) {
	if *f.fail {
		return nil, errProcFiles
	}
	return nil, nil
}

// f1ReadOnly makes the export let the caller READ only, as the attacker is.
var f1ReadOnly bool

// f1Write runs the REAL procWrite behind jukeboxBounded.
func f1Write(t *testing.T, s *Server, fh []byte, off uint64, count uint32, data []byte) (Status, *rpc.Call) {
	t.Helper()
	args := xdr.NewEncoder(nil)
	args.Opaque(fh)
	args.Uint64(off)
	args.Uint32(count)
	args.Uint32(2)
	args.Opaque(data)
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: procWrite, Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	if rs := s.jukeboxBounded(s.procWrite)(c); rs != rpc.StatusSuccess || len(res.Bytes()) < 4 {
		t.Fatalf("rpc status %v, %d bytes", rs, len(res.Bytes()))
	}
	return Status(binary.BigEndian.Uint32(res.Bytes())), c
}

func f1Server(t *testing.T, fail *bool) (*Server, []byte) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", f1FS{fail: fail}); err != nil {
		t.Fatal(err)
	}
	e := s.byPath["/a"]
	e.ro = false
	e.allow = func(*rpc.Call) (bool, bool) { return true, !f1ReadOnly }
	a, st := s.attrFor(e, "/f")
	if st != StatusOK {
		t.Fatalf("attrFor: %v", st)
	}
	return s, s.handles.Handle(e.id, "/f", a.obj)
}

// F1 control: with no attacker the victim's WRITE is IO past the window.
func TestF1WriteControlIsBounded(t *testing.T) {
	fail := true
	s, fh := f1Server(t, &fail)
	now := clockAt(t, 18_000_000)
	data := make([]byte, 4096)
	var got Status
	for i := 0; i < 10; i++ {
		got, _ = f1Write(t, s, fh, 0, 4096, data)
		*now = now.Add(5 * time.Second)
	}
	if got != StatusIO {
		t.Fatalf("control: victim %v after 45 s, want IO", got)
	}
}

// F1: a WRITE refused from its arguments alone (over writeMax, or an offset
// that cannot be added to its length) is answered before the driver and before
// the write-permission check looked at the object. It says nothing about the
// object, so a caller who matches the victim's offset and count cannot end the
// victim's run with it.
func TestF1ArgumentRefusalDoesNotEndAVictimsRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		off  uint64
		data []byte
	}{
		{"over writeMax", 0, make([]byte, writeMax+1)},
		{"offset overflow", math.MaxInt64, make([]byte, 4096)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fail := true
			s, fh := f1Server(t, &fail)
			now := clockAt(t, 18_100_000)
			victim := make([]byte, 4096)
			ios := 0
			for i := 0; i < 80; i++ { // 400 s, a retry every 5 s
				// The attacker uses the victim's offset and count: the
				// child the table keys the run by.
				if i%5 == 4 { // every 25 s
					f1ReadOnly = true
					st, c := f1Write(t, s, fh, tc.off, 4096, tc.data)
					f1ReadOnly = false
					if st != StatusInval || !c.FromArgs {
						t.Fatalf("attacker: status %v FromArgs %v, want INVAL from the arguments", st, c.FromArgs)
					}
				}
				got, c := f1Write(t, s, fh, 0, 4096, victim)
				if c.FromArgs {
					t.Fatal("the victim's well-formed WRITE is marked FromArgs")
				}
				if got == StatusIO {
					ios++
				} else if got != StatusJukebox {
					t.Fatalf("victim: %v", got)
				}
				*now = now.Add(5 * time.Second)
			}
			if ios == 0 {
				t.Errorf("the victim's WRITE stayed in JUKEBOX for 400 s")
			}
		})
	}
}
