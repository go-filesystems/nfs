package nfs

import (
	"errors"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

// escapeStatFS refuses every Stat the way os.Root does for a name that leaves
// the root.
type escapeStatFS struct{ nopFS }

func (escapeStatFS) Stat(string) (filesystem.Stat, error) {
	return nil, errors.New("statat /x: path escapes from parent")
}

// A name that leaves the root is not there, and it is not a failure of the
// moment: it answers NOENT and takes no slot in the table of failing objects.
func TestPathEscapesIsNotATransientFailure(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Export("/a", escapeStatFS{}); err != nil {
		t.Fatal(err)
	}
	if _, st := s.attrFor(s.byPath["/a"], "/f"); st != StatusNoEnt {
		t.Fatalf("a path that escapes: %v, want NOENT", st)
	}
	if s.transientStat.n.Load() != 0 || s.transient.n.Load() != 0 {
		t.Error("a path that escapes took a slot in a table of failing objects")
	}
}

// The three answers of a walk that found nothing, and the rate limit that
// repeats the last one: STALE only when every entry was read.
func TestRediscoverNothingFoundAnswersByWhatWasRead(t *testing.T) {
	var nobody handleID
	for _, tc := range []struct {
		name string
		bad  map[string]bool
		want Status
	}{
		{"everything read", nil, StatusStale},
		{"an entry answers I/O", map[string]bool{"/a/f": true}, StatusIO},
		{"the root answers I/O", map[string]bool{"/": true}, StatusIO},
	} {
		fs := pickyFS{treeFS: treeFS{dirs: restartTree()}, bad: tc.bad}
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Export("/", fs); err != nil {
			t.Fatal(err)
		}
		e := s.byPath["/"]
		now := time.Unix(5_000_000, 0)
		old := transientClock
		transientClock = func() time.Time { return now }
		if len(tc.bad) > 0 {
			// Past the window of the unreadable entry: it answers I/O.
			s.rediscoverSt(e, nobody)
			now = now.Add(transientWindow)
			s.rediscoverSt(e, nobody)
			now = now.Add(time.Second)
		}
		if _, st := s.rediscoverSt(e, nobody); st != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, st, tc.want)
		}
		if e.lastWalk.IsZero() {
			t.Errorf("%s: the walk was not counted against the interval", tc.name)
		}
		if _, st := s.rediscoverSt(e, nobody); st != tc.want {
			t.Errorf("%s inside the interval: %v, want %v", tc.name, st, tc.want)
		}
		transientClock = old
	}
}

// A live object whose own entry answers I/O is never STALE after a restart:
// retries at 0, 20 and 35 s answer JUKEBOX, JUKEBOX, I/O, and the object is
// found as soon as the driver recovers.
func TestRediscoverOfALiveObjectInIONeverAnswersStale(t *testing.T) {
	fail := false
	fs := flakyTreeFS{treeFS: treeFS{dirs: restartTree()}, fail: &fail}
	b, e, id := twinOf(t, fs, "/a/f")
	now := time.Unix(6_000_000, 0)
	old := transientClock
	defer func() { transientClock = old }()
	transientClock = func() time.Time { return now }
	fail = true
	for _, step := range []struct {
		after time.Duration
		want  Status
	}{
		{0, StatusJukebox},
		{20 * time.Second, StatusJukebox},
		{15 * time.Second, StatusIO},
	} {
		now = now.Add(step.after)
		if _, st := b.rediscoverSt(e, id); st != step.want {
			t.Fatalf("at +%v: %v, want %v", step.after, st, step.want)
		}
	}
	fail = false
	e.lastWalk = time.Time{} // the interval passed
	if p, st := b.rediscoverSt(e, id); st != StatusOK || p != "/a/f" {
		t.Errorf("once the driver recovers: %q %v, want /a/f OK", p, st)
	}
}

// With the table of failing objects full, a live handle gets its own window on
// the first request (JUKEBOX), never STALE and not an I/O another object's
// failures caused.
func TestRediscoverWithAFullTableIsJukeboxNotStale(t *testing.T) {
	fail := false
	fs := flakyTreeFS{treeFS: treeFS{dirs: restartTree()}, fail: &fail}
	b, e, id := twinOf(t, fs, "/a/f")
	for i := 0; i < transientMax; i++ {
		b.transient.failing(e.id, "/other"+string(rune(0x100+i)))
	}
	fail = true
	if _, st := b.rediscoverSt(e, id); st != StatusJukebox {
		t.Errorf("a live handle with a full table: %v, want JUKEBOX", st)
	}
}
