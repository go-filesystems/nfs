package nfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// The text of an error holds the name the client chose; a name that spells a
// matched fragment must not change what the error means.
func TestStatusForNeverReadsTheClientsName(t *testing.T) {
	for _, m := range substringStatus {
		name := "/dir/x " + m.frag + " y"
		for label, err := range map[string]error{
			"path error": &fs.PathError{Op: "stat", Path: name, Err: syscall.EIO},
			"link error": &os.LinkError{Op: "rename", Old: name, New: name, Err: syscall.EIO},
			"wrapped":    fmt.Errorf("driver: %w", &fs.PathError{Op: "stat", Path: name, Err: syscall.EIO}),
			"nested":     &fs.PathError{Op: "stat", Path: name, Err: &fs.PathError{Op: "x", Path: name, Err: syscall.EIO}},
		} {
			if st := statusFor(err, StatusIO); st != StatusIO {
				t.Errorf("%q, %s: %v, want I/O", m.frag, label, st)
			}
		}
		// The fragment in the error itself still counts.
		inner := errors.New("driver says " + m.frag)
		if st := statusFor(&fs.PathError{Op: "stat", Path: "/p", Err: inner}, StatusIO); st != m.status {
			t.Errorf("%q in the error: %v, want %v", m.frag, st, m.status)
		}
		if st := statusFor(&os.LinkError{Op: "rename", Old: "/p", New: "/q", Err: inner}, StatusIO); st != m.status {
			t.Errorf("%q in a link error: %v, want %v", m.frag, st, m.status)
		}
	}
}

// nameStatFS fails every Stat with an I/O error on a path that spells a
// fragment.
type nameStatFS struct{ nopFS }

func (nameStatFS) Stat(p string) (filesystem.Stat, error) {
	return nil, &fs.PathError{Op: "stat", Path: p, Err: syscall.EIO}
}

// An I/O error on an entry whose name holds a matched fragment is never NOENT.
func TestAttrForAnEntryNamedLikeAFragmentIsNotNoEnt(t *testing.T) {
	for _, m := range substringStatus {
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Export("/a", nameStatFS{}); err != nil {
			t.Fatal(err)
		}
		if _, st := s.attrFor(s.byPath["/a"], "/"+m.frag); st == StatusNoEnt || st == StatusStale {
			t.Errorf("an I/O error on %q: %v", m.frag, st)
		}
	}
}
