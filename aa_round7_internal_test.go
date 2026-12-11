package nfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// clockAt replaces the window clock for one test and returns the time it reads.
func clockAt(t *testing.T, start int64) *time.Time {
	t.Helper()
	now := time.Unix(start, 0)
	old := transientClock
	t.Cleanup(func() { transientClock = old })
	transientClock = func() time.Time { return now }
	return &now
}

// W1: a walk cut at the table size read nothing past the cut, so it cannot
// conclude that the object is gone.
func TestWalkCutOffIsNeverStale(t *testing.T) {
	b, e, id := twinOf(t, treeFS{dirs: restartTree()}, "/a/f")
	b.handles.max = 1
	if _, st := b.rediscoverSt(e, id); st != StatusIO {
		t.Fatalf("a walk cut at the table size answered %v, want I/O", st)
	}
	// Inside the rate limit the answer is the same, not STALE.
	if _, st := b.rediscoverSt(e, id); st != StatusIO {
		t.Fatalf("the repeated answer is %v, want I/O", st)
	}
	// Control: a walk that reaches the end finds it.
	b.handles.max = maxHandles
	e.lastWalk = time.Time{}
	if p, st := b.rediscoverSt(e, id); st != StatusOK || p != "/a/f" {
		t.Fatalf("control: %v %q", st, p)
	}
}

// statFailFS fails the Stat and the listing of the paths in bad with the
// error in it, and counts the listings of the root (the walks).
type statFailFS struct {
	treeFS
	bad   map[string]error
	walks *int
}

func (f statFailFS) Stat(p string) (filesystem.Stat, error) {
	if err := f.bad[p]; err != nil {
		return nil, err
	}
	return f.treeFS.Stat(p)
}

func (f statFailFS) ListDir(p string) ([]filesystem.DirEntry, error) {
	if p == "/" {
		*f.walks++
	}
	if err := f.bad["ls:"+p]; err != nil {
		return nil, err
	}
	return f.treeFS.ListDir(p)
}

// W2: a driver that words the client's path into its own error, with no
// fs.ErrNotExist inside, never gives NOENT to a liveness decision, whatever
// the path says, so a handle behind it is never STALE.
func TestNameInAPlainErrorNeverDecidesLiveness(t *testing.T) {
	for _, name := range []string{"not found", "no such", "does not exist", "path escapes"} {
		walks := 0
		bad := map[string]error{}
		fsys := statFailFS{treeFS: treeFS{dirs: restartTree()}, bad: bad, walks: &walks}
		b, e, id := twinOf(t, fsys, "/a/f")
		now := clockAt(t, 6_000_000)
		bad["/a/f"] = fmt.Errorf("btrfs: stat inode for %q: %w", "/"+name, syscall.EIO)
		bad["ls:/a"] = fmt.Errorf("xfs: read dir %q: %w", "/"+name, syscall.EIO)
		for i := 0; i < 5; i++ {
			e.lastWalk = time.Time{}
			*now = now.Add(20 * time.Second)
			if _, st := b.rediscoverSt(e, id); st == StatusStale || st == StatusNoEnt {
				t.Fatalf("name %q, round %d: %v", name, i, st)
			}
		}
		if _, st := b.attrOf(e, "/a/f", objID{}); st == StatusStale || st == StatusNoEnt {
			t.Fatalf("name %q: attrOf %v", name, st)
		}
		if _, st := b.listDirWith(e, "/a", liveStatus); st == StatusNoEnt {
			t.Fatalf("name %q: listing answered NOENT", name)
		}
	}
}

// The words still choose a procedure's reply code (a path that leaves the
// root is NOENT to a client); only the liveness decision refuses them.
func TestLiveStatusTakesNoEntFromTheErrorOnly(t *testing.T) {
	words := errors.New("statat /x: path escapes from parent")
	if got := statusFor(words, StatusIO); got != StatusNoEnt {
		t.Fatalf("statusFor on words: %v", got)
	}
	if got := liveStatus(words, StatusIO); got != StatusIO {
		t.Fatalf("liveStatus on words: %v, want the fallback", got)
	}
	wrapped := fmt.Errorf("x: %w", fs.ErrNotExist)
	if got := liveStatus(wrapped, StatusIO); got != StatusNoEnt {
		t.Fatalf("liveStatus on fs.ErrNotExist: %v", got)
	}
	if got := liveStatus(syscall.EACCES, StatusIO); got != StatusAccess {
		t.Fatalf("liveStatus on another status: %v", got)
	}
}

// W3: a listing that answers EMFILE is JUKEBOX for one window only, and the
// walk is rate-limited from then on.
func TestListingDescriptorExhaustionIsBounded(t *testing.T) {
	walks := 0
	bad := map[string]error{}
	fsys := statFailFS{treeFS: treeFS{dirs: restartTree()}, bad: bad, walks: &walks}
	b, e, _ := twinOf(t, fsys, "/a/f")
	var nobody handleID
	now := clockAt(t, 9_000_000)
	bad["ls:/a"] = &fs.PathError{Op: "open", Path: "a", Err: syscall.EMFILE}
	walks = 0
	var last Status
	sawJukebox := false
	for i := 0; i < 100; i++ {
		*now = now.Add(10 * time.Second)
		_, last = b.rediscoverSt(e, nobody)
		sawJukebox = sawJukebox || last == StatusJukebox
	}
	if !sawJukebox {
		t.Error("never JUKEBOX: the first window must retry")
	}
	if last != StatusIO {
		t.Errorf("after 33 windows: %v, want I/O", last)
	}
	if walks > 10 {
		t.Errorf("%d walks for 100 misses", walks)
	}
}

// timesFailFS fails the Times of the paths in bad.
type timesFailFS struct {
	treeFS
	bad map[string]error
}

func (f timesFailFS) Times(p string) (filesystem.FileTimes, error) {
	if err := f.bad[p]; err != nil {
		return filesystem.FileTimes{}, err
	}
	return filesystem.FileTimes{}, nil
}

// W3: a failing Times is bounded like a failing Stat, and heals.
func TestTimesFailureIsBoundedAndHeals(t *testing.T) {
	bad := map[string]error{}
	b, e, _ := twinOf(t, timesFailFS{treeFS: treeFS{dirs: restartTree()}, bad: bad}, "/a/f")
	now := clockAt(t, 9_500_000)
	bad["/a/f"] = syscall.EIO
	if _, st := b.attrFor(e, "/a/f"); st != StatusJukebox {
		t.Fatalf("first failure: %v", st)
	}
	*now = now.Add(transientWindow)
	if _, st := b.attrFor(e, "/a/f"); st != StatusJukebox {
		t.Fatalf("at the end of the window: %v", st)
	}
	*now = now.Add(time.Second)
	if _, st := b.attrFor(e, "/a/f"); st != StatusIO {
		t.Fatalf("past the window: %v, want I/O", st)
	}
	delete(bad, "/a/f")
	if _, st := b.attrFor(e, "/a/f"); st != StatusOK {
		t.Fatalf("healed: %v", st)
	}
	bad["/a/f"] = syscall.EIO
	if _, st := b.attrFor(e, "/a/f"); st != StatusJukebox {
		t.Fatalf("a new failure after healing starts a new window: %v", st)
	}
}

// replyWith runs the bounded wrapper over a procedure that answers st for a
// call whose first argument is the handle fh, and returns the reply's status.
func replyWith(s *Server, fh []byte, st Status) Status {
	args := xdr.NewEncoder(nil)
	args.Opaque(fh)
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Args: xdr.NewDecoder(append([]byte(nil), args.Bytes()...)), Res: res}
	p := s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
		_, _ = c.Args.Opaque() // the procedure consumes its arguments
		c.Reached = true
		c.Res.Uint32(uint32(st))
		c.Res.Uint32(7) // a body after the status
		return rpc.StatusSuccess
	})
	p(c)
	return Status(binary.BigEndian.Uint32(res.Bytes()))
}

// W3: whatever the procedure, a JUKEBOX that lasts is answered I/O, per handle;
// an OK answer ends the run.
func TestDispatcherBoundsEveryJukebox(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 7_000_000)
	h1, h2 := []byte("handle-one"), []byte("handle-two")
	if got := replyWith(s, h1, StatusJukebox); got != StatusJukebox {
		t.Fatalf("first: %v", got)
	}
	*now = now.Add(transientWindow)
	if got := replyWith(s, h1, StatusJukebox); got != StatusJukebox {
		t.Fatalf("end of window: %v", got)
	}
	*now = now.Add(time.Second)
	if got := replyWith(s, h1, StatusJukebox); got != StatusIO {
		t.Fatalf("past the window: %v, want I/O", got)
	}
	if got := replyWith(s, h2, StatusJukebox); got != StatusJukebox {
		t.Fatalf("another handle has its own window: %v", got)
	}
	if got := replyWith(s, h1, StatusStale); got != StatusStale {
		t.Fatalf("a status that is not JUKEBOX is left alone: %v", got)
	}
	if got := replyWith(s, h1, StatusOK); got != StatusOK {
		t.Fatalf("OK: %v", got)
	}
	if got := replyWith(s, h1, StatusJukebox); got != StatusJukebox {
		t.Fatalf("after an OK the run starts again: %v", got)
	}
	// A call with no decodable handle and a failed call pass through.
	res := xdr.NewEncoder(nil)
	c := &rpc.Call{Args: xdr.NewDecoder(nil), Res: res}
	p := s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
		c.Res.Uint32(uint32(StatusJukebox))
		return rpc.StatusSuccess
	})
	p(c)
	if got := Status(binary.BigEndian.Uint32(res.Bytes())); got != StatusJukebox {
		t.Fatalf("no handle: %v", got)
	}
	garbage := s.jukeboxBounded(func(*rpc.Call) rpc.Status { return rpc.StatusGarbageArgs })
	got := rpc.StatusSuccess
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("a failed call with no reply made the wrapper panic: %v", r)
			}
		}()
		got = garbage(&rpc.Call{Args: xdr.NewDecoder(nil), Res: xdr.NewEncoder(nil)})
	}()
	if got != rpc.StatusGarbageArgs {
		t.Fatalf("garbage args: %v", got)
	}
}

// sourcesHere decides ONCE whether the package sources sit beside the test
// binary (go.mod is the witness). An emulated target runs the binary away from
// them and skips; the native jobs of the same CI read them. When they are here,
// a missing or unparsable file is a failure, never a skip.
func sourcesHere(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("go.mod"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("no sources beside the test binary (emulated target)")
	}
}

// sourceFiles lists every non-test .go file of the package.
func sourceFiles(t *testing.T) []string {
	t.Helper()
	sourcesHere(t)
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() && strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			names = append(names, n)
		}
	}
	if len(names) < 10 {
		t.Fatalf("only %d source files found: %v", len(names), names)
	}
	return names
}

// parse reads one non-test source file of the package.
func parse(t *testing.T, name string) *ast.File {
	t.Helper()
	sourcesHere(t)
	f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// ⛔ Every procedure of the program is registered through shared or exclusive,
// and both wrap [Server.jukeboxBounded]: a procedure added later cannot answer
// an unbounded JUKEBOX.
func TestEveryProcedureIsRegisteredThroughTheBound(t *testing.T) {
	f := parse(t, "nfsproc.go")
	var procs *ast.CompositeLit
	var wrappers = map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok && id.Name == "Procs" {
				procs, _ = x.Value.(*ast.CompositeLit)
			}
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				id, _ := x.Lhs[0].(*ast.Ident)
				fl, _ := x.Rhs[0].(*ast.FuncLit)
				if id != nil && fl != nil && (id.Name == "shared" || id.Name == "exclusive") {
					bounded := false
					ast.Inspect(fl, func(m ast.Node) bool {
						if call, ok := m.(*ast.CallExpr); ok {
							if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "jukeboxBounded" {
								bounded = true
							}
						}
						return true
					})
					wrappers[id.Name] = bounded
				}
			}
		}
		return true
	})
	if procs == nil {
		t.Fatal("no Procs table found")
	}
	if !wrappers["shared"] || !wrappers["exclusive"] {
		t.Fatalf("shared and exclusive must both wrap jukeboxBounded: %v", wrappers)
	}
	n := 0
	for _, el := range procs.Elts {
		kv := el.(*ast.KeyValueExpr)
		name := kv.Key.(*ast.Ident).Name
		call, ok := kv.Value.(*ast.CallExpr)
		if name == "procNull" {
			continue
		}
		if !ok {
			t.Errorf("%s is not registered through shared or exclusive", name)
			continue
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || (id.Name != "shared" && id.Name != "exclusive") {
			t.Errorf("%s is not registered through shared or exclusive", name)
		}
		n++
	}
	if n < 20 {
		t.Errorf("only %d procedures found", n)
	}
}

// ⛔ StatusJukebox is written in one set of functions: the classifier, the one
// bound, the walk's reading of it, and the producers that hand it to the bound
// on the same line. A new site elsewhere is a JUKEBOX without a window.
func TestJukeboxIsProducedOnlyWhereItIsBounded(t *testing.T) {
	// The number of mentions allowed per function: a second bare
	// `return StatusJukebox` inside an allowed function changes the count.
	allowed := map[string]int{
		"statusFor":      1, // the classifier
		"bound":          1, // the window of a call with no child name
		"boundBy":        1, // the window of a call that names a child
		"unreadNow":      1, // the walk's reading of it
		"attrForWith":    1, // Stat and Times, each through bound
		"attrFromStat":   1, // the Times read of a Stat in hand, through bound
		"objectOf":       1, // the identity read, through bound
		"rediscoverSt":   2, // the walk's own verdict (its entries are bounded), and the replay an eviction already had its extra walk for (bounded by jukeboxBounded, keyed by the handle)
		"jukeboxBounded": 1, // the dispatcher wrapper
		"keepAnswer":     1, // a reader, not a producer: the reply cache does not keep a JUKEBOX answer
	}
	got := map[string]int{}
	for _, name := range sourceFiles(t) {
		f := parse(t, name)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "StatusJukebox" {
					if _, ok := allowed[fd.Name.Name]; !ok {
						t.Errorf("%s: StatusJukebox in %s, outside the bounded producers", name, fd.Name.Name)
					}
					got[fd.Name.Name]++
				}
				return true
			})
		}
	}
	for fn, want := range allowed {
		if got[fn] != want {
			t.Errorf("%s mentions StatusJukebox %d times, want %d: review the new site and its window", fn, got[fn], want)
		}
	}
}

// The bound itself: only JUKEBOX is touched, and only past the window.
func TestBoundOnlyTouchesAJukeboxPastTheWindow(t *testing.T) {
	var tr transients
	now := clockAt(t, 8_000_000)
	if got := tr.bound(1, "k", StatusStale); got != StatusStale {
		t.Fatalf("STALE: %v", got)
	}
	if !tr.idle() {
		t.Fatal("a status other than JUKEBOX was tracked")
	}
	if got := tr.bound(1, "k", StatusJukebox); got != StatusJukebox {
		t.Fatalf("first: %v", got)
	}
	*now = now.Add(transientWindow)
	if got := tr.bound(1, "k", StatusJukebox); got != StatusJukebox {
		t.Fatalf("at the end of the window: %v", got)
	}
	*now = now.Add(time.Second)
	if got := tr.bound(1, "k", StatusJukebox); got != StatusIO {
		t.Fatalf("past: %v", got)
	}
}

// W4: a path error or a link error with nothing inside it is a driver bug, not
// a crash of the server.
//
// ⛔ The test itself never calls Error on these values, which is what the
// server must survive: fmt.Errorf("%w") and a "%v" of err both do, outside
// any recover of ours. Under qemu-user (the ppc64le lane) the nil
// dereference inside PathError.Error is not always turned into a panic but
// can be a fatal fault, which killed the whole test binary on main at
// a1220bc. Cases are named by a label, and the wrapper does not format
// what it wraps.
func TestErrorTextSurvivesAnEmptyPathError(t *testing.T) {
	for _, c := range []struct {
		label string
		err   error
	}{
		{"path", &fs.PathError{Op: "stat", Path: "x"}},
		{"link", &os.LinkError{Op: "link", Old: "a", New: "b"}},
		{"wrapped path", silentWrap{&fs.PathError{Op: "stat", Path: "x"}}},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", c.label, r)
				}
			}()
			if got := statusFor(c.err, StatusIO); got != StatusIO {
				t.Errorf("%s: %v, want the fallback", c.label, got)
			}
		}()
	}
}

// silentWrap wraps an error without reading its text: the wrapper a driver
// would build with %w, minus the call to Error that %w makes at once.
type silentWrap struct{ inner error }

func (w silentWrap) Error() string { return "wrapped" }
func (w silentWrap) Unwrap() error { return w.inner }

// Windows names descriptor exhaustion ERROR_TOO_MANY_OPEN_FILES, a different
// value from EMFILE; both spellings (and ENFILE) are JUKEBOX everywhere.
func TestBothSpellingsOfDescriptorExhaustionAreJukebox(t *testing.T) {
	for label, err := range map[string]error{
		"EMFILE": errProcFiles, "second spelling": errProcFilesAlt, "ENFILE": errSysFiles,
	} {
		if got := statusFor(fmt.Errorf("open: %w", err), StatusIO); got != StatusJukebox {
			t.Errorf("%s: %v", label, got)
		}
	}
}

// A call with no decodable handle has no window to join: a JUKEBOX stays
// JUKEBOX however long it lasts, and an OK reply while nothing fails does no
// decoding at all (the common path of every reply).
func TestDispatcherWithoutAHandleAndTheIdlePath(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 7_500_000)
	reply := func(st Status) Status {
		res := xdr.NewEncoder(nil)
		p := s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
			c.Res.Uint32(uint32(st))
			return rpc.StatusSuccess
		})
		p(&rpc.Call{Args: xdr.NewDecoder(nil), Res: res})
		return Status(binary.BigEndian.Uint32(res.Bytes()))
	}
	for i := 0; i < 5; i++ {
		if got := reply(StatusJukebox); got != StatusJukebox {
			t.Fatalf("round %d: %v, want JUKEBOX: nothing names a window", i, got)
		}
		*now = now.Add(transientWindow / 2)
	}

	fh := []byte("an-idle-handle")
	enc := xdr.NewEncoder(nil)
	enc.Opaque(fh)
	raw := append([]byte(nil), enc.Bytes()...)
	run := func() float64 {
		return testing.AllocsPerRun(50, func() {
			c := &rpc.Call{Args: xdr.NewDecoder(raw), Res: xdr.NewEncoder(nil)}
			s.jukeboxBounded(func(c *rpc.Call) rpc.Status {
				c.Reached = true
				c.Res.Uint32(uint32(StatusOK))
				return rpc.StatusSuccess
			})(c)
		})
	}
	idle := run()
	s.transientStat.bound(0, "busy", StatusJukebox) // something is failing now
	if busy := run(); !(idle < busy) {
		t.Fatalf("an OK reply on an idle table allocates %v, busy %v: the idle path must skip the decode", idle, busy)
	}
}

// The same refusal, asserted rather than survived: a nil Err gives the empty
// text and the fallback status, with the panic caught and named.
func TestErrorTextOfAnEmptyErrorIsEmptyNotACrash(t *testing.T) {
	for label, err := range map[string]error{
		"path": &fs.PathError{Op: "stat", Path: "x"},
		"link": &os.LinkError{Op: "link", Old: "a", New: "b"},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", label, r)
				}
			}()
			if got := errorText(err); got != "" {
				t.Errorf("%s: text %q, want empty", label, got)
			}
		}()
	}
}

// A procedure that wrote no status word is passed through untouched.
func TestDispatcherPassesAShortReplyThrough(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	res := xdr.NewEncoder(nil)
	var rs rpc.Status
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("panic %v", r)
			}
		}()
		rs = s.jukeboxBounded(func(*rpc.Call) rpc.Status { return rpc.StatusSuccess })(
			&rpc.Call{Args: xdr.NewDecoder(nil), Res: res})
	}()
	if rs != rpc.StatusSuccess || res.Len() != 0 {
		t.Fatalf("status %v, %d bytes written", rs, res.Len())
	}
}
