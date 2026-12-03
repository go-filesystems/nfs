package nfs

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

func TestCleanPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/", "/"},
		{"", "/"},
		{"//a//b/", "/a/b"},
		{"/a/./b", "/a/b"},
		{"/a/../b", "/b"},
		{"/../../etc", "/etc"},
		{"a/b", "/a/b"},
		{"/a/b/..", "/a"},
	} {
		if got := cleanPath(tc.in); got != tc.want {
			t.Errorf("cleanPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParentOf(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/", "/"},
		{"/a", "/"},
		{"/a/b", "/a"},
		{"noslash", "/"},
	} {
		if got := parentOf(tc.in); got != tc.want {
			t.Errorf("parentOf(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestJoinNameLongPath(t *testing.T) {
	// A legal component appended to an already-enormous directory must be
	// refused rather than extending the path space without bound.
	dir := "/" + string(make([]byte, maxPath))
	for i := 1; i < len(dir); i++ {
		dir = dir[:i] + "x" + dir[i+1:]
	}
	if _, st := joinName(dir, "x"); st != StatusNameTooLong {
		t.Fatalf("joinName on an over-long path = %v, want NAMETOOLONG", st)
	}
}

func TestFtypeOf(t *testing.T) {
	for _, tc := range []struct {
		mode uint16
		want uint32
	}{
		{sIFREG | 0o644, ftypeReg},
		{sIFDIR | 0o755, ftypeDir},
		{sIFLNK | 0o777, ftypeLnk},
		{sIFBLK, ftypeBlk},
		{sIFCHR, ftypeChr},
		{sIFSOCK, ftypeSock},
		{sIFIFO, ftypeFifo},
		{0o644, ftypeReg}, // no type bits at all
	} {
		if got := ftypeOf(tc.mode); got != tc.want {
			t.Errorf("ftypeOf(%#o) = %d, want %d", tc.mode, got, tc.want)
		}
	}
}

func TestStatusFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want Status
	}{
		{"nil", nil, StatusOK},
		{"not exist", fs.ErrNotExist, StatusNoEnt},
		{"exist", fs.ErrExist, StatusExist},
		{"permission", fs.ErrPermission, StatusAccess},
		{"invalid", fs.ErrInvalid, StatusInval},
		{"shrink", filesystem.ErrShrinkUnsupported, StatusNotSupp},
		{"text not found", errors.New(`fat32: "/x" not found`), StatusNoEnt},
		{"text no such", errors.New("no such file"), StatusNoEnt},
		{"text does not exist", errors.New("it does not exist"), StatusNoEnt},
		{"text not a dir", errors.New("iso9660: not a directory"), StatusNotDir},
		{"text is a dir", errors.New("is a directory"), StatusIsDir},
		{"text not regular", errors.New("not a regular file"), StatusInval},
		{"text not symlink", errors.New("not a symbolic link"), StatusInval},
		{"text not empty", errors.New("directory not empty"), StatusNotEmpty},
		{"text read-only", errors.New("iso9660: filesystem is read-only"), StatusROFS},
		{"text exists", errors.New("path already exists"), StatusExist},
		{"text no space", errors.New("no space left"), StatusNoSpc},
		{"text too many", errors.New("too many links"), StatusMLink},
		{"unknown", errors.New("boom"), StatusIO},
	} {
		if got := statusFor(tc.err, StatusIO); got != tc.want {
			t.Errorf("%s: statusFor = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// --- handle store ----------------------------------------------------------

func TestHandleStoreRoundTrip(t *testing.T) {
	s, err := newHandleStore()
	if err != nil {
		t.Fatalf("newHandleStore: %v", err)
	}
	obj := mkObjID(5, 1)
	h1 := s.Handle(1, "/a", obj)
	if len(h1) != handleSize {
		t.Fatalf("handle length = %d, want %d", len(h1), handleSize)
	}
	h2 := s.Handle(1, "/a", obj)
	if string(h1) != string(h2) {
		t.Fatal("the same object minted two different handles")
	}
	h3 := s.Handle(2, "/a", obj)
	if string(h1) == string(h3) {
		t.Fatal("the same path in two exports minted the same handle")
	}
	h4 := s.Handle(1, "/a", mkObjID(5, 2))
	if string(h1) == string(h4) {
		t.Fatal("two objects at one path minted the same handle")
	}
	k, got, stale, ok := s.Resolve(h1)
	if !ok || stale || k.export != 1 || k.path != "/a" || got != obj {
		t.Fatalf("Resolve = (%+v, %v, stale=%v, ok=%v)", k, got, stale, ok)
	}

	// A handle must not disclose the path it names.
	if idx := indexOf(h1, []byte("/a")); idx >= 0 {
		t.Fatalf("handle bytes contain the path at offset %d", idx)
	}
}

func indexOf(hay, needle []byte) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if string(hay[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}

func TestHandleStoreRejects(t *testing.T) {
	s, _ := newHandleStore()
	obj := mkObjID(5, 1)
	good := s.Handle(1, "/a", obj)

	t.Run("wrong length", func(t *testing.T) {
		if _, _, _, ok := s.Resolve(good[:handleSize-1]); ok {
			t.Fatal("a short handle resolved")
		}
	})
	t.Run("wrong magic", func(t *testing.T) {
		bad := append([]byte(nil), good...)
		bad[0] ^= 0xff
		if _, _, stale, ok := s.Resolve(bad); ok || stale {
			t.Fatalf("a handle with a wrong magic: stale=%v ok=%v, want BADHANDLE", stale, ok)
		}
	})
	t.Run("previous layout is stale", func(t *testing.T) {
		// Minted by this program before an upgrade: well-formed, so the client
		// is told to look the file up again rather than that its handle is
		// malformed.
		old := append([]byte(nil), good...)
		binary.BigEndian.PutUint32(old[0:4], handleMagicV4)
		k, _, stale, ok := s.Resolve(old)
		if ok || !stale || k.export != 0 {
			t.Fatalf("previous-layout handle = (%+v, stale=%v, ok=%v), want stale with no export", k, stale, ok)
		}
	})
	t.Run("forged path id", func(t *testing.T) {
		// Flip a path-id bit and keep the rest: the MAC is what stops a client
		// naming a path nobody looked up.
		bad := append([]byte(nil), good...)
		bad[offPath+3] ^= 0x01
		if _, _, _, ok := s.Resolve(bad); ok {
			t.Fatal("a forged handle resolved")
		}
	})
	t.Run("forged object id", func(t *testing.T) {
		bad := append([]byte(nil), good...)
		bad[offObj+15] ^= 0x01
		if _, _, _, ok := s.Resolve(bad); ok {
			t.Fatal("a handle with an edited object id resolved")
		}
	})
	t.Run("another key", func(t *testing.T) {
		other, _ := newHandleStore()
		h := other.Handle(1, "/a", obj)
		if _, _, stale, ok := s.Resolve(h); ok || stale {
			t.Fatalf("a handle under another key: stale=%v ok=%v, want BADHANDLE", stale, ok)
		}
	})
	t.Run("same key, path never seen here", func(t *testing.T) {
		// Authentic but unknown: stale, with the export named so the server
		// can look for the path.
		twin := newHandleStoreWith(s.key, 0)
		h := twin.Handle(7, "/elsewhere", obj)
		k, _, stale, ok := s.Resolve(h)
		if ok || !stale || k.export != 7 {
			t.Fatalf("an unknown authentic handle = (%+v, stale=%v, ok=%v)", k, stale, ok)
		}
	})
}

func TestHandleStoreFull(t *testing.T) {
	s, _ := newHandleStore()
	s.max = 2
	obj := mkObjID(5, 1)
	s.Handle(1, "/a", obj)
	s.Handle(1, "/b", obj)
	// Touch /a so /b is the least recently used, then overflow with /c.
	ha := s.Handle(1, "/a", obj)
	hc := s.Handle(1, "/c", obj)
	if n := len(s.byPath); n != 2 || len(s.byID) != 2 || s.lru.Len() != 2 {
		t.Fatalf("table size = %d/%d/%d, want 2", n, len(s.byID), s.lru.Len())
	}
	if _, _, _, ok := s.Resolve(ha); !ok {
		t.Fatal("recently used /a was evicted")
	}
	if _, _, _, ok := s.Resolve(hc); !ok {
		t.Fatal("new /c does not resolve")
	}
	hb := newHandleStoreWith(s.key, 0).Handle(1, "/b", obj)
	if _, _, stale, ok := s.Resolve(hb); ok || !stale {
		t.Fatalf("evicted /b: stale=%v ok=%v, want stale (recoverable by rediscover)", stale, ok)
	}
	// Handing /b out again re-learns it (evicting the new LRU) with the
	// same id: an evicted handle is unknown, never different.
	if h2 := s.Handle(1, "/b", obj); !bytes.Equal(h2, hb) {
		t.Fatal("re-learned /b differs")
	}
	s.fileID(1, "/d")
	if len(s.byPath) != 2 {
		t.Fatalf("table grew past its cap: %d", len(s.byPath))
	}
}

func TestHandleStoreLookupAndDuplicates(t *testing.T) {
	s, _ := newHandleStore()
	if _, ok := s.lookupID(handleID{1}); ok {
		t.Fatal("lookupID found an id nobody learned")
	}
	obj := mkObjID(5, 1)
	id := s.learn(1, "/a", obj)
	if id2 := s.learn(1, "/a", obj); id2 != id || len(s.byPath) != 1 || len(s.byID) != 1 || s.lru.Len() != 1 {
		t.Fatalf("relearning a path grew the table: %d/%d/%d", len(s.byPath), len(s.byID), s.lru.Len())
	}
	if k, ok := s.lookupID(id); !ok || k.path != "/a" || k.export != 1 {
		t.Fatalf("lookupID = (%+v, %v)", k, ok)
	}
	// A MAC-valid handle carrying a known id under another export is stale,
	// not a hit: the id alone does not name the entry.
	h := s.Handle(1, "/a", obj)
	forged := bytes.Clone(h)
	forged[offPath-1] = 2 // export 2
	copy(forged[offMAC:], s.mac(forged[0:offMAC]))
	if _, _, stale, ok := s.Resolve(forged); ok || !stale {
		t.Fatalf("known id under the wrong export: stale=%v ok=%v", stale, ok)
	}
}

func TestNewHandleStoreCSPRNGFailure(t *testing.T) {
	orig := randRead
	t.Cleanup(func() { randRead = orig })

	boom := errors.New("no entropy")
	randRead = func(b []byte) (int, error) { return 0, boom }
	if _, err := newHandleStore(); !errors.Is(err, boom) {
		t.Fatalf("newHandleStore with a dead CSPRNG = %v, want %v", err, boom)
	}
	// The second read must be checked too, or the epoch would be zero on a
	// partially-failing CSPRNG.
	calls := 0
	randRead = func(b []byte) (int, error) {
		calls++
		if calls == 1 {
			return len(b), nil
		}
		return 0, boom
	}
	if _, err := newHandleStore(); !errors.Is(err, boom) {
		t.Fatalf("newHandleStore with a failing epoch read = %v, want %v", err, boom)
	}
	randRead = orig
	if _, err := New(); err != nil {
		t.Fatalf("New after restoring the CSPRNG: %v", err)
	}
	randRead = func(b []byte) (int, error) { return 0, boom }
	if _, err := New(); !errors.Is(err, boom) {
		t.Fatalf("New with a dead CSPRNG = %v, want it to refuse", err)
	}
}

// --- the Opener probe ------------------------------------------------------

type probeFile interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

type nopFS struct{}

func (nopFS) Close() error                                  { return nil }
func (nopFS) ReadFile(string) ([]byte, error)               { return nil, nil }
func (nopFS) ListDir(string) ([]filesystem.DirEntry, error) { return nil, nil }
func (nopFS) Stat(string) (filesystem.Stat, error) {
	return filesystem.NewStat(sIFDIR|0o755, 0, 3), nil
}
func (nopFS) WriteFile(string, []byte, os.FileMode) error { return nil }
func (nopFS) ReadLink(string) (string, error)             { return "", nil }
func (nopFS) MkDir(string, os.FileMode) error             { return nil }
func (nopFS) DeleteFile(string) error                     { return nil }
func (nopFS) DeleteDir(string) error                      { return nil }
func (nopFS) Rename(string, string) error                 { return nil }

// probeNamed returns a *named interface distinct from filesystem.File* with
// the very same method set. Go compares method sets by type identity, so this
// is NOT filesystem.Opener, and the probe must say so.
type probeNamed struct{ nopFS }

func (probeNamed) OpenFile(p string) (probeFile, error) { return nil, nil }

// probeNative is the real thing: OpenFile returning filesystem.File.
type probeNative struct{ nopFS }

func (probeNative) OpenFile(p string) (File, error) { return nil, nil }

type probeNilFile struct{ nopFS }

func (probeNilFile) OpenFile(p string) (File, error) { return nil, nil }

type probeArity struct{ nopFS }

func (probeArity) OpenFile(p string) probeFile { return nil }

type probeExtraArg struct{ nopFS }

func (probeExtraArg) OpenFile(p string, n int) (probeFile, error) { return nil, nil }

type probeNotString struct{ nopFS }

func (probeNotString) OpenFile(n int) (probeFile, error) { return nil, nil }

type probeWrongResult struct{ nopFS }

func (probeWrongResult) OpenFile(p string) (int, error) { return 0, nil }

type probeNotError struct{ nopFS }

func (probeNotError) OpenFile(p string) (probeFile, int) { return nil, 0 }

type probeErr struct{ nopFS }

var errProbe = errors.New("probe: open failed")

func (probeErr) OpenFile(p string) (File, error) { return nil, errProbe }

func TestOpenerFor(t *testing.T) {
	t.Run("declared with the interface module's File", func(t *testing.T) {
		if openerFor(probeNative{}) == nil {
			t.Fatal("the probe missed a real filesystem.Opener")
		}
	})
	// Every case below has a method named OpenFile and is still not the
	// capability. The first is the one worth stating out loud: identical
	// shape, identical semantics, different named type. Accepting it would
	// mean matching by structure again, which is what the reflection probe
	// this replaced had to do because the interface module had no tagged
	// release carrying Opener.
	for _, tc := range []struct {
		name string
		fs   any
	}{
		{"a structurally identical but distinct File type", probeNamed{}},
		{"no OpenFile at all", nopFS{}},
		{"wrong arity", probeArity{}},
		{"extra argument", probeExtraArg{}},
		{"argument is not a path", probeNotString{}},
		{"result does not satisfy File", probeWrongResult{}},
		{"second result is not an error", probeNotError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if openerFor(tc.fs) != nil {
				t.Fatal("the probe accepted something that is not filesystem.Opener")
			}
		})
	}
	t.Run("open error is propagated", func(t *testing.T) {
		e := &export{open: openerFor(probeErr{})}
		if _, err := e.openFile("/x"); !errors.Is(err, errProbe) {
			t.Fatalf("open error = %v, want %v", err, errProbe)
		}
	})
	t.Run("a nil File with no error is refused, not dereferenced", func(t *testing.T) {
		e := &export{open: openerFor(probeNilFile{})}
		if _, err := e.openFile("/x"); !errors.Is(err, errNilFile) {
			t.Fatalf("open error = %v, want errNilFile", err)
		}
	})
}

// --- timestamps ------------------------------------------------------------

type timedStat struct {
	filesystem.Stat
	when int64
}

func (t timedStat) ModTime() int64 { return t.when }

type timedFS struct{ nopFS }

func (timedFS) Stat(string) (filesystem.Stat, error) {
	return timedStat{Stat: filesystem.NewStat(sIFREG|0o644, 3, 9), when: 1234567890}, nil
}

func TestAttrUsesDriverModTime(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Export("/", timedFS{}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	a, st := s.attrFor(s.byPath["/"], "/f")
	if st != StatusOK {
		t.Fatalf("attrFor: %v", st)
	}
	if a.mtime != 1234567890 || a.atime != 1234567890 || a.ctime != 1234567890 {
		t.Fatalf("timestamps = %d/%d/%d, want the driver's ModTime", a.atime, a.mtime, a.ctime)
	}
	_ = time.Now
}

// TestAttrSyntheticFileIDOverflow: a zero inode needs a synthetic fileid, and
// a full handle table evicts to provide it instead of failing.
func TestAttrSyntheticFileIDOverflow(t *testing.T) {
	s, _ := New()
	if err := s.Export("/", zeroInodeFS{}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	s.handles.max = 1
	s.handles.Handle(s.byPath["/"].id, "/other", mkObjID(1, 1))
	a, st := s.attrFor(s.byPath["/"], "/f")
	if st != StatusOK || a.fileid>>63 != 1 {
		t.Fatalf("attrFor with a full handle table = %v fileid %x, want OK, synthetic", st, a.fileid)
	}
}

type zeroInodeFS struct{ nopFS }

func (zeroInodeFS) Stat(string) (filesystem.Stat, error) {
	return filesystem.NewStat(sIFREG|0o644, 0, 0), nil
}

func TestExportValidation(t *testing.T) {
	s, _ := New()
	for _, bad := range []string{"", "relative", "/a/", "/a/../b", "//a"} {
		if err := s.Export(bad, nopFS{}); !errors.Is(err, ErrExportPath) {
			t.Errorf("Export(%q) = %v, want ErrExportPath", bad, err)
		}
	}
	if err := s.Export("/ok", nopFS{}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if err := s.Export("/ok", nopFS{}); !errors.Is(err, ErrExportExists) {
		t.Fatalf("duplicate Export = %v, want ErrExportExists", err)
	}
}

func TestServeWithoutExports(t *testing.T) {
	s, _ := New()
	if err := s.Serve(nil); !errors.Is(err, ErrNoExports) {
		t.Fatalf("Serve with no exports = %v, want ErrNoExports", err)
	}
	if err := s.ListenAndServe("127.0.0.1:0"); !errors.Is(err, ErrNoExports) {
		t.Fatalf("ListenAndServe with no exports = %v, want ErrNoExports", err)
	}
	if err := s.ListenAndServe("256.256.256.256:99999"); err == nil {
		t.Fatal("ListenAndServe on an unusable address returned nil")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestListenAndServeRuns covers the success path through the convenience
// wrapper, which otherwise only ever fails in tests.
func TestListenAndServeRuns(t *testing.T) {
	s, _ := New()
	if err := s.Export("/", nopFS{}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe("127.0.0.1:0") }()
	// Close races the listen; retry until the server is up enough to close.
	for range 100 {
		if err := s.Close(); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	<-done
}

func TestExportByIDMissing(t *testing.T) {
	s, _ := New()
	if e := s.exportByID(99); e != nil {
		t.Fatal("exportByID returned an export for an unknown id")
	}
}

// --- procedures driven directly ---------------------------------------------
//
// A few branches cannot be reached from the wire because they depend on
// server state a client cannot create: a handle minted before a restart, an
// export that has gone away, a full handle table. Calling the procedure with
// a hand-built rpc.Call reaches them without pretending they are unreachable.

// invoke runs one procedure and returns its RPC status and reply decoder.
func invoke(p rpc.Proc, args []byte) (rpc.Status, *xdr.Decoder) {
	res := xdr.NewEncoder(nil)
	st := p(&rpc.Call{Args: xdr.NewDecoder(args), Res: res})
	return st, xdr.NewDecoder(res.Bytes())
}

// fhArgs encodes a single file handle as a procedure argument list.
func fhArgs(h []byte) []byte {
	e := xdr.NewEncoder(nil)
	e.Opaque(h)
	return e.Bytes()
}

func newTestServer(t *testing.T) (*Server, []byte) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Export("/", nopFS{}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	return s, handleFor(t, s, "/")
}

// handleFor mints the handle of whatever sits at path of the root export, the
// way a LOOKUP would: from the object's identity as the driver reports it now.
func handleFor(t *testing.T, s *Server, path string) []byte {
	t.Helper()
	e := s.byPath["/"]
	s.fsmu.Lock()
	a, st := s.attrFor(e, path)
	s.fsmu.Unlock()
	if st != StatusOK {
		t.Fatalf("attrFor(%q) = %v", path, st)
	}
	return s.handles.Handle(e.id, path, a.obj)
}

// TestStaleHandleAfterRestart: an authentic handle for a path that no longer
// exists must be reported stale so the client re-walks from the mount root,
// never silently resolved to something else — and one minted under another
// key (a restart without SetHandleKey) is a bad handle.
func TestStaleHandleAfterRestart(t *testing.T) {
	s, _ := newTestServer(t)
	twin := newHandleStoreWith(s.handles.key, 0)
	gone := twin.Handle(s.byPath["/"].id, "/gone", mkObjID(9, 9))
	st, d := invoke(s.procGetAttr, fhArgs(gone))
	if st != rpc.StatusSuccess {
		t.Fatalf("GETATTR: rpc status %v", st)
	}
	if got, _ := d.Uint32(); Status(got) != StatusStale {
		t.Fatalf("GETATTR for a path that is gone = %v, want STALE", Status(got))
	}

	other, _ := New()
	other.Export("/", nopFS{})
	_, h := newTestServer(t)
	_, d = invoke(other.procGetAttr, fhArgs(h))
	if got, _ := d.Uint32(); Status(got) != StatusBadHandle {
		t.Fatalf("GETATTR with another key's handle = %v, want BADHANDLE", Status(got))
	}
}

// TestHandleForAVanishedExport covers a handle that authenticates but whose
// export is no longer registered.
func TestHandleForAVanishedExport(t *testing.T) {
	s, h := newTestServer(t)
	s.mu.Lock()
	delete(s.byID, s.byPath["/"].id)
	s.mu.Unlock()
	_, d := invoke(s.procGetAttr, fhArgs(h))
	got, _ := d.Uint32()
	if Status(got) != StatusStale {
		t.Fatalf("GETATTR for a vanished export = %v, want STALE", Status(got))
	}
}

// TestHandleTableFullEvictsAndRediscovers: with the table at its cap the server
// keeps minting handles (MNT, CREATE), and a handle it evicted is recovered by
// rediscover rather than refused for ever.
func TestHandleTableFullEvictsAndRediscovers(t *testing.T) {
	t.Run("MNT", func(t *testing.T) {
		s, err := New()
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := s.Export("/", nopFS{}); err != nil {
			t.Fatalf("Export: %v", err)
		}
		s.handles.max = 1
		s.handles.learn(s.byPath["/"].id, "/other", mkObjID(1, 1))
		e := xdr.NewEncoder(nil)
		e.String("/")
		_, d := invoke(s.procMnt, e.Bytes())
		if got, _ := d.Uint32(); got != mountOK {
			t.Fatalf("MNT with a full handle table = %d, want OK", got)
		}
	})
	t.Run("CREATE", func(t *testing.T) {
		s, h := newTestServer(t)
		s.byPath["/"].ro = false
		s.handles.max = 1
		e := xdr.NewEncoder(nil)
		e.Opaque(h)
		e.String("x")
		e.Uint32(0) // UNCHECKED
		for range 4 {
			e.Bool(false)
		}
		e.Uint32(0)
		e.Uint32(0)
		_, d := invoke(s.procCreate, e.Bytes())
		got, _ := d.Uint32()
		if Status(got) != StatusOK {
			t.Fatalf("CREATE with a full handle table = %v, want OK", Status(got))
		}
		if hasFH, _ := d.Uint32(); hasFH != 1 {
			t.Fatal("CREATE did not return a handle")
		}
	})
	t.Run("evicted handle is rediscovered", func(t *testing.T) {
		s, h := newTestServer(t)
		root := s.byPath["/"]
		// Evict the root handle's entry by filling the (size 1) table.
		s.handles.max = 1
		s.handles.learn(root.id, "/elsewhere", mkObjID(1, 1))
		if _, _, stale, ok := s.handles.Resolve(h); ok || !stale {
			t.Fatalf("root handle after eviction: stale=%v ok=%v", stale, ok)
		}
		_, d := invoke(s.procGetAttr, fhArgs(h))
		if got, _ := d.Uint32(); Status(got) != StatusOK {
			t.Fatalf("GETATTR on an evicted handle = %v, want OK via rediscover", Status(got))
		}
	})
}

// TestNilStatIsAServerFault: a driver that returns (nil, nil) from Stat would
// otherwise take a nil dereference in a connection goroutine with no recover,
// killing every mount the process holds.
func TestNilStatIsAServerFault(t *testing.T) {
	s, _ := New()
	if err := s.Export("/", nilStatFS{}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if _, st := s.attrFor(s.byPath["/"], "/"); st != StatusServerFault {
		t.Fatalf("attrFor on a nil Stat = %v, want SERVERFAULT", st)
	}
}

type nilStatFS struct{ nopFS }

func (nilStatFS) Stat(string) (filesystem.Stat, error) { return nil, nil }

func TestExportRejectsANilFilesystem(t *testing.T) {
	s, _ := New()
	if err := s.Export("/", nil); !errors.Is(err, ErrNilFilesystem) {
		t.Fatalf("Export(nil) = %v, want ErrNilFilesystem", err)
	}
}

// stubAuth is an authenticator that is never consulted: the test is about
// whether the server accepts being GIVEN one, not about what it does with it.
type stubAuth struct{}

func (stubAuth) Flavor() uint32                              { return 6 }
func (stubAuth) Authenticate(*rpc.AuthCall) rpc.AuthDecision { return rpc.AuthDecision{} }

// TestSetAuthenticatorOnlyBeforeServing: a server that is already answering
// clients must not change flavours underneath them. A client that mounted a
// moment earlier would be on the old configuration with no way to tell, and
// the symptom would appear on some later call with nothing to connect it to.
func TestSetAuthenticatorOnlyBeforeServing(t *testing.T) {
	s, _ := newTestServer(t)
	if err := s.SetAuthenticator(stubAuth{}); err != nil {
		t.Fatalf("SetAuthenticator before serving: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })
	// Serve sets started under the same lock SetAuthenticator takes, so the
	// only way to observe the transition is to wait for it.
	for range 100 {
		if err := s.SetAuthenticator(stubAuth{}); errors.Is(err, ErrServing) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Error("SetAuthenticator kept being accepted after Serve started")
}

// TestMntAnnouncesTheAuthenticatorsFlavour: the Linux client READS the
// flavour list in the MNT reply and refuses to mount when the sec= it was
// asked for is absent — before it ever sends an NFS call. A server that
// authenticates with Kerberos and does not say so here answers "access denied
// by server", which names neither the list nor the flavour. It cost a CI run.
func TestMntAnnouncesTheAuthenticatorsFlavour(t *testing.T) {
	read := func(t *testing.T, s *Server) []uint32 {
		t.Helper()
		e := xdr.NewEncoder(nil)
		e.String("/")
		_, d := invoke(s.procMnt, e.Bytes())
		if got, _ := d.Uint32(); got != mountOK {
			t.Fatalf("MNT = %d, want MNT3ERR_OK", got)
		}
		d.SetLimit(64)
		if _, err := d.Opaque(); err != nil { // the root handle
			t.Fatal(err)
		}
		n, err := d.Uint32()
		if err != nil {
			t.Fatal(err)
		}
		flavours := make([]uint32, 0, n)
		for range n {
			f, err := d.Uint32()
			if err != nil {
				t.Fatal(err)
			}
			flavours = append(flavours, f)
		}
		return flavours
	}

	t.Run("without an authenticator", func(t *testing.T) {
		s, _ := newTestServer(t)
		if got := read(t, s); len(got) != 2 || got[0] != rpc.AuthUnix || got[1] != rpc.AuthNull {
			t.Errorf("flavours = %v, want [AUTH_UNIX AUTH_NULL]", got)
		}
	})
	t.Run("with one", func(t *testing.T) {
		s, _ := newTestServer(t)
		if err := s.SetAuthenticator(stubAuth{}); err != nil {
			t.Fatal(err)
		}
		got := read(t, s)
		if len(got) != 3 {
			t.Fatalf("flavours = %v, want three", got)
		}
		// The stronger flavour first: a client choosing for itself should
		// land on the one that proves something.
		if got[0] != 6 || got[1] != rpc.AuthUnix || got[2] != rpc.AuthNull {
			t.Errorf("flavours = %v, want [RPCSEC_GSS AUTH_UNIX AUTH_NULL]", got)
		}
	})
}

// TestSetTLSOnlyBeforeServing: like SetAuthenticator, a server already
// answering clients must not change underneath them.
func TestSetTLSOnlyBeforeServing(t *testing.T) {
	s, _ := newTestServer(t)
	if err := s.SetTLS(&tls.Config{}); err != nil {
		t.Fatalf("SetTLS before serving: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })
	for range 100 {
		if err := s.SetTLS(&tls.Config{}); errors.Is(err, ErrServing) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Error("SetTLS kept being accepted after Serve started")
}
