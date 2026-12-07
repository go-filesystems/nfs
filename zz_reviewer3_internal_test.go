package nfs

import (
	"testing"

	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// dirOpArg resolves the table row only; the identity check is attrOf's. A
// MAC-valid handle whose row exists but whose object was replaced therefore
// passes dirOpArg and is answered STALE by mutablePrologue's attrOf. This
// observes whether a read-only caller's call is marked there.
func TestReviewer3ReadOnlyCreateOnReplacedDirIsUnmarked(t *testing.T) {
	fail := true
	s, _, _ := rvServer(t, &fail)
	e := s.byPath["/a"]
	var bogus objID
	bogus[0] = 0x5a
	stale := s.handles.Handle(e.id, "/g", bogus)
	a := xdr.NewEncoder(nil)
	a.Opaque(stale)
	a.String("n")
	a.Uint32(createUnchecked)
	a.Uint32(0) // mode unset
	a.Uint32(0) // uid
	a.Uint32(0) // gid
	a.Uint32(0) // size
	a.Uint32(0) // atime
	a.Uint32(0) // mtime
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Proc: procCreate, Args: xdr.NewDecoder(a.Bytes()), Res: res}
	rvReadOnly = true
	defer func() { rvReadOnly = false }()
	if rs := s.procCreate(c); rs != rpc.StatusSuccess {
		t.Fatalf("rpc %v", rs)
	}
	if st := Status(uint32(res.Bytes()[0])<<24 | uint32(res.Bytes()[1])<<16 | uint32(res.Bytes()[2])<<8 | uint32(res.Bytes()[3])); st != StatusStale {
		t.Fatalf("status %v, want STALE (dirOpArg did not answer it)", st)
	}
	if c.Reached {
		t.Fatalf("read-only caller marked Reached on a STALE dir")
	}
}
