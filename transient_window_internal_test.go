package nfs

import (
	"errors"
	"io/fs"
	"strconv"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

func withClock(t *testing.T, now *time.Time) {
	t.Helper()
	old := transientClock
	t.Cleanup(func() { transientClock = old })
	transientClock = func() time.Time { return *now }
}

// An object not seen failing for longer than the window starts a fresh run: a
// failure long after an earlier one is not one that never cleared.
func TestTransientRunUnseenForTheWindowStartsAgain(t *testing.T) {
	var tr transients
	now := time.Unix(3_000_000, 0)
	withClock(t, &now)
	if tr.failing(1, "/f") {
		t.Fatal("first failure expired")
	}
	now = now.Add(30 * time.Second)
	if tr.failing(1, "/f") {
		t.Fatal("a failure exactly at the window expired")
	}
	now = now.Add(transientForget + time.Second) // unseen for longer than the forget time: the run is over
	if tr.failing(1, "/f") {
		t.Fatal("a failure after a gap longer than the forget time was taken for an old one")
	}
	if got, _ := spanOf(&tr, 1, "/f"); !got.first.Equal(now) {
		t.Errorf("the run was not restarted: first=%v now=%v", got.first, now)
	}
	now = now.Add(20 * time.Second)
	if tr.failing(1, "/f") {
		t.Error("expired inside the fresh window")
	}
	now = now.Add(20 * time.Second)
	if !tr.failing(1, "/f") {
		t.Error("did not expire past the fresh window")
	}
}

// A full table makes room for a new object by dropping the one longest unseen,
// whether its run is old or live: the new object gets its own window.
func TestTransientFullTableMakesRoomForANewObject(t *testing.T) {
	var tr transients
	now := time.Unix(3_500_000, 0)
	withClock(t, &now)
	for i := 0; i < transientMax; i++ {
		tr.failing(1, "/o"+strconv.Itoa(i))
		now = now.Add(time.Millisecond)
	}
	if tr.failing(1, "/new") {
		t.Error("a full table of live runs refused a new object")
	}
	if n := tr.n.Load(); n != transientMax {
		t.Errorf("count after the eviction = %d, want %d", n, transientMax)
	}
	if _, ok := spanOf(&tr, 1, "/o0"); ok {
		t.Error("the longest unseen object was kept")
	}
	if _, ok := spanOf(&tr, 1, "/o1"); !ok {
		t.Error("an object seen later than the evicted one was dropped")
	}
}

// With nothing failing, recovered takes no lock: it must not wait for a held mu.
func TestTransientRecoveredTakesNoLockWhenNothingFails(t *testing.T) {
	var tr transients
	tr.mu.Lock()
	done := make(chan struct{})
	go func() { tr.recovered(1, "/f"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("recovered waited for the lock with nothing failing")
	}
	tr.mu.Unlock()
	<-done
}

// statFS fails Stat with a scripted error.
type statFS struct {
	nopFS
	err *error
}

func (f statFS) Stat(string) (filesystem.Stat, error) {
	if *f.err != nil {
		return nil, *f.err
	}
	return filesystem.NewStat(sIFREG|0o644, 1, 3), nil
}

// A Stat error is NOENT only when it says the object is not there. Anything else
// is transient: JUKEBOX, then IO past the window, never STALE.
func TestStatErrorClassification(t *testing.T) {
	var serr error
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", statFS{err: &serr}); err != nil {
		t.Fatal(err)
	}
	e := s.byPath["/a"]
	now := time.Unix(4_000_000, 0)
	withClock(t, &now)

	serr = fs.ErrNotExist
	if _, st := s.attrFor(e, "/f"); st != StatusNoEnt {
		t.Errorf("not exist: %v, want NOENT", st)
	}
	serr = errors.New("weird driver failure")
	if _, st := s.attrFor(e, "/f"); st != StatusJukebox {
		t.Errorf("unknown error: %v, want JUKEBOX", st)
	}
	now = now.Add(20 * time.Second)
	s.attrFor(e, "/f")
	now = now.Add(15 * time.Second)
	if _, st := s.attrFor(e, "/f"); st != StatusIO {
		t.Errorf("unknown error past the window: %v, want IO", st)
	}
	serr = nil
	s.attrFor(e, "/f")
	serr = errors.New("weird driver failure")
	if _, st := s.attrFor(e, "/f"); st != StatusJukebox {
		t.Errorf("after a recovery: %v, want JUKEBOX", st)
	}
}
