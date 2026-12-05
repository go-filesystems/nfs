package nfs

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// rediscover is rediscoverSt reduced to found or not, for the walk tests.
func (s *Server) rediscover(e *export, id handleID) (string, bool) {
	p, st := s.rediscoverSt(e, id)
	return p, st == StatusOK
}

// flakyTreeFS is treeFS whose Identity fails transiently while *fail is set.
type flakyTreeFS struct {
	treeFS
	fail *bool
}

func (f flakyTreeFS) Identity(p string) (uint64, uint64, error) {
	if *f.fail {
		return 0, 0, errors.New("too many open files")
	}
	return f.treeFS.Identity(p)
}

// After a restart every handle is resolved by a walk. A walk that meets a
// transient Identity error has read nothing it can conclude from: it answers
// JUKEBOX, never STALE, and it does not use up the walk the retry needs.
func TestReview4RediscoverDuringTransientIsStale(t *testing.T) {
	fail := false
	fs := flakyTreeFS{treeFS: treeFS{dirs: restartTree()}, fail: &fail}
	b, e, id := twinOf(t, fs, "/a/f")
	fail = true
	if _, st := b.rediscoverSt(e, id); st != StatusJukebox {
		t.Fatalf("during the transient error: %v, want JUKEBOX", st)
	}
	fail = false
	if p, st := b.rediscoverSt(e, id); st != StatusOK || p != "/a/f" {
		t.Errorf("right after it: %q %v, want /a/f OK", p, st)
	}
}

// fhArg carries the walk's verdict to the client: JUKEBOX while an entry cannot
// be read, then the live handle's path once it can, and STALE for a handle that
// names nothing (that last case is TestRediscoverBranches').
func TestFhArgAnswersTheRediscoveryVerdict(t *testing.T) {
	fail := false
	fs := flakyTreeFS{treeFS: treeFS{dirs: restartTree()}, fail: &fail}
	key, _ := NewHandleKey()
	a, _ := New()
	a.Export("/", fs)
	a.SetHandleKey(key)
	ea := a.byPath["/"]
	mint := func(p string) []byte {
		na, st := a.attrFor(ea, p)
		if st != StatusOK {
			t.Fatalf("attrFor(%q): %v", p, st)
		}
		return a.handles.Handle(ea.id, p, na.obj)
	}
	live := mint("/a/f")
	b, _ := New()
	b.Export("/", fs)
	b.SetHandleKey(key)
	call := func(h []byte) (string, Status) {
		e := xdr.NewEncoder(nil)
		e.Opaque(h)
		_, p, _, st, garbage := b.fhArg(&rpc.Call{Args: xdr.NewDecoder(e.Bytes()), Res: xdr.NewEncoder(nil)})
		if garbage {
			t.Fatal("garbage")
		}
		return p, st
	}
	fail = true
	if _, st := call(live); st != StatusJukebox {
		t.Errorf("during the error: %v, want JUKEBOX", st)
	}
	fail = false
	if p, st := call(live); st != StatusOK || p != "/a/f" {
		t.Errorf("after it: %q %v, want /a/f OK", p, st)
	}
}

// A walk that completes with no transient error and finds nothing is STALE,
// and is then not repeated for rediscoverInterval.
func TestRediscoverCompleteWalkIsStale(t *testing.T) {
	fail := false
	fs := flakyTreeFS{treeFS: treeFS{dirs: restartTree()}, fail: &fail}
	b, e, _ := twinOf(t, fs, "/a/f")
	var nobody handleID
	if _, st := b.rediscoverSt(e, nobody); st != StatusStale {
		t.Errorf("a walk that read everything and found nothing: %v, want STALE", st)
	}
}

// createReply must not mint the handle of the new object from a failed
// attribute read: its object id is zero, and the handle would be STALE for ever.
// CREATE, MKDIR and SYMLINK all end in it.
func TestCreateReplyWithATransientIdentityHasNoHandle(t *testing.T) {
	s, e, ierr := scriptedServer(t)
	*ierr = errors.New("too many open files")
	c := &rpc.Call{Res: xdr.NewEncoder(nil)}
	s.createReply(c, e, "/", "/new", fattr{}, false)
	*ierr = nil
	d := xdr.NewDecoder(c.Res.Bytes())
	if st, _ := d.Uint32(); Status(st) != StatusOK {
		t.Fatalf("status %v, want OK (the object was made)", Status(st))
	}
	if follows, _ := d.Bool(); follows {
		t.Error("a handle follows although the identity could not be read")
	}
	if attrs, _ := d.Bool(); attrs {
		t.Error("post-op attributes follow although the identity could not be read")
	}
}

// And with the identity readable, the handle follows and resolves.
func TestCreateReplyWithAnIdentityHasAHandle(t *testing.T) {
	s, e, _ := scriptedServer(t)
	c := &rpc.Call{Res: xdr.NewEncoder(nil)}
	s.createReply(c, e, "/", "/new", fattr{}, false)
	d := xdr.NewDecoder(c.Res.Bytes())
	_, _ = d.Uint32()
	if follows, _ := d.Bool(); !follows {
		t.Fatal("no handle follows")
	}
	h, err := d.Opaque()
	if err != nil {
		t.Fatal(err)
	}
	k, obj, stale, ok := s.handles.Resolve(h)
	if !ok || stale {
		t.Fatalf("resolve: ok=%v stale=%v", ok, stale)
	}
	if _, st := s.attrOf(e, k.path, obj); st != StatusOK {
		t.Errorf("the handle CREATE sends: %v, want OK", st)
	}
}

func TestTransientWindowIsThirtySeconds(t *testing.T) {
	if transientWindow != 30*time.Second {
		t.Errorf("transientWindow = %v", transientWindow)
	}
}

// One object that stays transient for longer than the window answers I/O, never
// STALE and never an identity of the fallback; a recovery starts the window anew.
func TestTransientIdentityIsBoundedByTheWindow(t *testing.T) {
	s, e, ierr := scriptedServer(t)
	now := time.Unix(1_000_000, 0)
	defer func(old func() time.Time) { transientClock = old }(transientClock)
	transientClock = func() time.Time { return now }
	*ierr = errors.New("too many open files")
	for _, step := range []struct {
		after time.Duration
		want  Status
	}{
		{0, StatusJukebox},
		{transientWindow, StatusJukebox},
		{time.Second, StatusIO},
		{25 * time.Second, StatusIO},
		{25 * time.Second, StatusIO},
	} {
		now = now.Add(step.after)
		if a, st := s.attrFor(e, "/f"); st != step.want || a.obj != (objID{}) {
			t.Fatalf("after +%v: %v obj %x, want %v and no id", step.after, st, a.obj, step.want)
		}
	}
	// The driver recovers: the real identity, and a later failure starts over.
	*ierr = nil
	if _, st := s.attrFor(e, "/f"); st != StatusOK {
		t.Fatalf("recovered: %v", st)
	}
	*ierr = errors.New("too many open files")
	if _, st := s.attrFor(e, "/f"); st != StatusJukebox {
		t.Errorf("a new failure after a recovery: %v, want JUKEBOX", st)
	}
	// Another object has its own window.
	if _, st := s.attrFor(e, "/g"); st != StatusJukebox {
		t.Errorf("another object: %v, want JUKEBOX", st)
	}
}

// A rediscovery walk that keeps meeting an unreadable entry is bounded by that
// entry's window: past it the entry is known damaged, the walk counts it as read,
// a handle found nowhere is STALE, and the walk is then rate-limited (a miss does
// not cost a walk every time) instead of repeating for ever.
func TestRediscoverTransientIsBoundedByTheWindow(t *testing.T) {
	fail := false
	fs := flakyTreeFS{treeFS: treeFS{dirs: restartTree()}, fail: &fail}
	b, e, _ := twinOf(t, fs, "/a/f")
	var nobody handleID
	now := time.Unix(2_000_000, 0)
	defer func(old func() time.Time) { transientClock = old }(transientClock)
	transientClock = func() time.Time { return now }
	fail = true
	if _, st := b.rediscoverSt(e, nobody); st != StatusJukebox {
		t.Fatalf("first: %v, want JUKEBOX", st)
	}
	if !e.lastWalk.IsZero() {
		t.Fatal("a walk that read nothing was counted against the interval")
	}
	now = now.Add(20 * time.Second)
	if _, st := b.rediscoverSt(e, nobody); st != StatusJukebox {
		t.Fatalf("inside the window: %v, want JUKEBOX", st)
	}
	now = now.Add(15 * time.Second)
	if _, st := b.rediscoverSt(e, nobody); st != StatusIO {
		t.Errorf("past the window: %v, want I/O (an entry is known damaged, so absence is unproven)", st)
	}
	if e.lastWalk.IsZero() {
		t.Error("that walk was not counted against the interval: every miss would walk again")
	}
	// The next miss costs no walk: the rate limit answers.
	last := e.lastWalk
	if _, st := b.rediscoverSt(e, nobody); st != StatusIO || e.lastWalk != last {
		t.Errorf("a miss inside the interval: %v, walked again: %v", st, e.lastWalk != last)
	}
}

// The table of tracked objects is bounded, and a full table is fair: a new
// failing object is tracked (it gets its own window) and the object longest
// unseen makes room, the table never grows, and a recovery frees a slot.
func TestTransientTableIsBounded(t *testing.T) {
	var tr transients
	now := time.Unix(4_400_000, 0)
	withClock(t, &now)
	name := func(i int) string { return "/p" + string(rune('A'+i%26)) + string(rune(0x100+i)) }
	for i := 0; i < transientMax; i++ {
		if tr.failing(1, name(i)) {
			t.Fatalf("object %d expired while the table had room", i)
		}
		now = now.Add(time.Millisecond)
	}
	if len(tr.since) != transientMax || tr.order.Len() != transientMax {
		t.Fatalf("%d objects tracked (list %d), want %d", len(tr.since), tr.order.Len(), transientMax)
	}
	if tr.failing(2, "/new") {
		t.Error("a new object in a full table must be tracked with its own window")
	}
	if len(tr.since) != transientMax || tr.order.Len() != transientMax {
		t.Errorf("the table grew to %d (list %d)", len(tr.since), tr.order.Len())
	}
	if _, ok := spanOf(&tr, 2, "/new"); !ok {
		t.Error("the new object is not tracked")
	}
	// A tracked object that keeps failing is moved to the front, so it is not
	// the one that makes room next.
	now = now.Add(time.Millisecond)
	tr.failing(1, name(1))
	tr.failing(2, "/newer")
	if _, ok := spanOf(&tr, 1, name(1)); !ok {
		t.Error("an object just seen failing was evicted")
	}
	if _, ok := spanOf(&tr, 1, name(2)); ok {
		t.Error("the longest unseen object was kept")
	}
	tr.recovered(1, name(1))
	if _, ok := spanOf(&tr, 1, name(1)); ok || len(tr.since) != transientMax-1 || tr.order.Len() != transientMax-1 {
		t.Errorf("a recovery did not free its slot: len %d list %d", len(tr.since), tr.order.Len())
	}
	tr.recovered(1, name(1)) // a second recovery of the same object changes nothing
	if len(tr.since) != transientMax-1 {
		t.Errorf("recovering an untracked object changed the table: %d", len(tr.since))
	}
	for i := 0; i < transientMax; i++ {
		tr.recovered(1, name(i))
	}
	tr.recovered(2, "/new")
	tr.recovered(2, "/newer")
	if tr.n.Load() != 0 || len(tr.since) != 0 || tr.order.Len() != 0 {
		t.Errorf("after every recovery: count %d, len %d, list %d", tr.n.Load(), len(tr.since), tr.order.Len())
	}
}

// The fairness defect: with the table full of other objects' runs, an object's
// first failure is JUKEBOX, never an immediate IO, and costs no sweep.
func TestTransientFullTableDoesNotAnswerIOToAFirstFailure(t *testing.T) {
	var tr transients
	for i := 0; i < 5*transientMax; i++ {
		if tr.failing(1, "/x"+strconv.Itoa(i)) {
			t.Fatalf("first failure of object %d answered IO", i)
		}
	}
	if len(tr.since) != transientMax {
		t.Errorf("table holds %d", len(tr.since))
	}
}

// The locked path (what every successful read cost before the fast path),
// for comparison with the benchmark below it.
func BenchmarkTransientRecoveredSomethingFailing(b *testing.B) {
	var tr transients
	tr.failing(1, "/other")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		tr.recovered(1, "/f")
	}
}

func BenchmarkTransientRecoveredNothingFailing(b *testing.B) {
	var tr transients
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		tr.recovered(1, "/f")
	}
}
