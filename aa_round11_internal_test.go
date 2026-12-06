package nfs

import (
	"fmt"
	"testing"
	"time"
)

// spray fails one LOOKUP per distinct name in dir, 2*transientMax of them, one
// every 10 ms from the clock's current time.
func spray(s *Server, now *time.Time, proc uint32, dir []byte) {
	for i := 0; i < 2*transientMax; i++ {
		*now = now.Add(10 * time.Millisecond)
		replyProc(s, proc, dir, fmt.Sprintf("name-%d", i), StatusJukebox)
	}
}

// F1: one failing directory and a spray of names must cost ONE row. Keyed by
// name, the spray filled the table, and every other caller's first JUKEBOX was
// answered IO once the sprayed run was older than a window.
func TestNameSprayCostsOneRow(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 11_000_000)
	spray(s, now, procLookup, []byte("dead-dir"))
	if n := s.transientStat.n.Load(); n != 1 {
		t.Fatalf("a spray of %d names made %d rows, want 1", 2*transientMax, n)
	}
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procRead, []byte("another-file"), "", StatusJukebox); got != StatusJukebox {
		t.Errorf("another caller's first JUKEBOX after the spray: %v, want JUKEBOX", got)
	}
	// The failing directory itself is bounded, for a name it never saw too.
	if got := replyProc(s, procLookup, []byte("dead-dir"), "never-seen", StatusJukebox); got != StatusIO {
		t.Errorf("the failing directory after its window: %v, want IO", got)
	}
}

// F2: the hangover. After a spray ends, rows were kept for transientForget; a
// new object must still get its own window well inside that time.
func TestNameSprayLeavesNoHangover(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 11_100_000)
	spray(s, now, procCreate, []byte("failing-dir"))
	*now = now.Add(transientForget - 2*transientWindow)
	if got := replyProc(s, procGetAttr, []byte("a-new-object"), "", StatusJukebox); got != StatusJukebox {
		t.Errorf("a new object %v after the spray: %v, want JUKEBOX", transientForget-2*transientWindow, got)
	}
}

// A definite answer about a SIBLING does not end the run of a failing child, and
// the child's own answer does; a row with no name is ended by any answer.
func TestSiblingAnswerDoesNotEndAChildsRun(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 11_200_000)
	dir := []byte("a-dir")
	replyProc(s, procLookup, dir, "a", StatusJukebox)
	replyProc(s, procLookup, dir, "b", StatusOK) // a sibling: the run of "a" goes on
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procLookup, dir, "a", StatusJukebox); got != StatusIO {
		t.Fatalf("a failing child with a sibling's OK beside it: %v, want IO", got)
	}
	replyProc(s, procLookup, dir, "a", StatusOK) // its own answer ends it
	if got := replyProc(s, procLookup, dir, "a", StatusJukebox); got != StatusJukebox {
		t.Errorf("after the child's own OK: %v, want a fresh JUKEBOX", got)
	}
	// A row with no name is ended by the answer of any name.
	replyProc(s, procCreate, dir, "", StatusJukebox)
	replyProc(s, procCreate, dir, "n", StatusOK)
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procCreate, dir, "", StatusJukebox); got != StatusJukebox {
		t.Errorf("a nameless run after a named OK: %v, want a fresh JUKEBOX", got)
	}
	if whoOf("") != 0 || whoOf("x") == 0 || whoOf("x") != whoOf("x") || whoOf("x") == whoOf("y") {
		t.Errorf("whoOf: %x %x %x", whoOf(""), whoOf("x"), whoOf("y"))
	}
}

// fillTable fails transientMax distinct keys at the clock's time; "k0" is the
// least recently seen.
func fillTable(tr *transients) {
	for i := 0; i < transientMax; i++ {
		tr.failing(1, fmt.Sprintf("k%d", i))
	}
}

// Edges of the forget time on a row: silent for exactly transientForget still
// continues the run; a nanosecond more starts a fresh one.
func TestForgetEdgeOnARow(t *testing.T) {
	for _, tc := range []struct {
		gap  time.Duration
		want bool
	}{{transientForget, true}, {transientForget + time.Nanosecond, false}} {
		var tr transients
		now := clockAt(t, 11_300_000)
		tr.failing(1, "k")
		*now = now.Add(tc.gap)
		if got := tr.failing(1, "k"); got != tc.want {
			t.Errorf("after %v of silence: expired %v, want %v", tc.gap, got, tc.want)
		}
	}
}

// Edges of the window: exactly transientWindow after the first failure is not
// yet expired.
func TestWindowEdge(t *testing.T) {
	for _, tc := range []struct {
		gap  time.Duration
		want bool
	}{{transientWindow, false}, {transientWindow + time.Nanosecond, true}} {
		var tr transients
		now := clockAt(t, 11_400_000)
		tr.failing(1, "k")
		*now = now.Add(tc.gap)
		if got := tr.failing(1, "k"); got != tc.want {
			t.Errorf("%v after the first failure: expired %v, want %v", tc.gap, got, tc.want)
		}
	}
}

// Edge of what a dropped row leaves behind: a row last seen exactly
// transientForget ago was still running, so the object that pushes it out joins
// its run; a nanosecond more and it was over.
func TestDroppedRowEdge(t *testing.T) {
	for _, tc := range []struct {
		gap  time.Duration
		want bool
	}{{transientForget, true}, {transientForget + time.Nanosecond, false}} {
		var tr transients
		now := clockAt(t, 11_500_000)
		fillTable(&tr)
		*now = now.Add(tc.gap)
		if got := tr.failing(1, "newcomer"); got != tc.want {
			t.Errorf("row dropped after %v: newcomer expired %v, want %v", tc.gap, got, tc.want)
		}
	}
}

// Edge of the overflow watermark's life: a newcomer joins the oldest dropped
// run when the last drop was exactly transientForget ago, not a nanosecond more.
func TestOverflowWatermarkEdge(t *testing.T) {
	for _, tc := range []struct {
		extra time.Duration
		want  bool
	}{{0, true}, {time.Nanosecond, false}} {
		var tr transients
		now := clockAt(t, 11_600_000)
		base := *now
		fillTable(&tr)
		*now = base.Add(10 * time.Second)
		tr.failing(1, "x1") // drops k0 (seen at base): watermark = base, at base+10s
		*now = base.Add(10*time.Second + transientForget + tc.extra)
		// The row dropped now was last seen over transientForget ago: it leaves
		// nothing, and the watermark is the one set by the first drop.
		if got := tr.failing(1, "x2"); got != tc.want {
			t.Errorf("watermark %v+%v old: expired %v, want %v", transientForget, tc.extra, got, tc.want)
		}
	}
}

// noteDropped at its edges: the watermark keeps the OLDEST first failure and is
// replaced once it is older than transientForget (exactly that old: kept).
func TestNoteDroppedEdges(t *testing.T) {
	at := time.Unix(11_700_000, 0)
	f0 := at.Add(-time.Hour)
	for _, tc := range []struct {
		name      string
		now       time.Time
		first     time.Time
		wantFirst time.Time
	}{
		{"exactly forget old, later first: kept", at.Add(transientForget), f0.Add(time.Second), f0},
		{"older than forget: replaced", at.Add(transientForget + time.Nanosecond), f0.Add(time.Second), f0.Add(time.Second)},
		{"within forget, earlier first: replaced", at.Add(time.Second), f0.Add(-time.Second), f0.Add(-time.Second)},
		{"within forget, later first: kept", at.Add(time.Second), f0.Add(time.Second), f0},
	} {
		tr := transients{overflowFirst: f0, overflowAt: at}
		tr.noteDropped(tc.now, &transientEntry{transientSpan: transientSpan{tc.first, tc.now}})
		if !tr.overflowFirst.Equal(tc.wantFirst) || !tr.overflowAt.Equal(tc.now) {
			t.Errorf("%s: first %v at %v", tc.name, tr.overflowFirst, tr.overflowAt)
		}
	}
	// A run silent for longer than transientForget leaves nothing.
	tr := transients{overflowFirst: f0, overflowAt: at}
	now := at.Add(time.Hour)
	tr.noteDropped(now, &transientEntry{transientSpan: transientSpan{f0, now.Add(-transientForget - time.Nanosecond)}})
	if !tr.overflowAt.Equal(at) || !tr.overflowFirst.Equal(f0) {
		t.Errorf("a finished run changed the watermark: %v %v", tr.overflowFirst, tr.overflowAt)
	}
	tr = transients{overflowFirst: f0, overflowAt: at}
	tr.noteDropped(now, &transientEntry{transientSpan: transientSpan{f0, now.Add(-transientForget)}})
	if !tr.overflowAt.Equal(now) {
		t.Errorf("a run silent for exactly transientForget left nothing")
	}
}

// LOOKUP(dir, "") is answered INVAL without the driver, and carries no name: it
// must not end the run of a named failing child, however often it is sent.
func TestEmptyNameAnswerDoesNotEndAChildsRun(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 11_800_000)
	dir := []byte("a-dir")
	var got Status
	for i := 0; i < 30; i++ { // 600 s, a retry and an empty name every 20 s
		got = replyProc(s, procLookup, dir, "a", StatusJukebox)
		replyProc(s, procLookup, dir, "", StatusInval)
		*now = now.Add(20 * time.Second)
	}
	if got != StatusIO {
		t.Errorf("after 600 s of LOOKUP(dir, \"\"): %v, want IO", got)
	}
}

// A sibling that fails and is answered, again and again, never gives the child
// that is being retried a fresh window.
func TestFlappingSiblingDoesNotRestartAChildsRun(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 12_000_000)
	dir := []byte("a-dir")
	var got Status
	for i := 0; i < 30; i++ {
		// The sibling comes first, so the followed child's last failure is up to
		// 20 s old when it fails: its retries must keep it the followed one.
		replyProc(s, procLookup, dir, "flap", StatusJukebox)
		replyProc(s, procLookup, dir, "flap", StatusOK)
		got = replyProc(s, procLookup, dir, "victim", StatusJukebox)
		if i >= 2 && got != StatusIO { // 40 s in: the window has passed, at every step
			t.Fatalf("step %d: %v, want IO", i, got)
		}
		*now = now.Add(20 * time.Second)
	}
	if got != StatusIO {
		t.Errorf("a retried child beside a flapping sibling: %v, want IO", got)
	}
}

// A child that failed first and is never retried does not pin the row: once it
// has been idle for a window the next child to fail takes the row over, and that
// child's answer ends the run.
func TestAbandonedChildDoesNotPinTheRow(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 12_100_000)
	dir := []byte("a-dir")
	replyProc(s, procLookup, dir, "abandoned", StatusJukebox)
	*now = now.Add(20 * time.Second)
	replyProc(s, procLookup, dir, "victim", StatusJukebox) // not yet: abandoned is only 20 s idle
	replyProc(s, procLookup, dir, "victim", StatusOK)      // so this answer is not the followed child's
	*now = now.Add(20 * time.Second)
	replyProc(s, procLookup, dir, "victim", StatusJukebox) // 40 s idle: victim takes over
	replyProc(s, procLookup, dir, "victim", StatusOK)      // ends the run
	*now = now.Add(200 * time.Second)
	if got := replyProc(s, procLookup, dir, "victim", StatusJukebox); got != StatusJukebox {
		t.Errorf("the first failure of a new blip, 200 s later: %v, want JUKEBOX", got)
	}
}

// A sibling that fails and then recovers does not give the first failing child a
// fresh window: the row stays the first child's until that child is answered.
func TestSiblingFailureAndRecoveryKeepsTheFirstChildsRun(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 11_900_000)
	dir := []byte("a-dir")
	replyProc(s, procLookup, dir, "a", StatusJukebox)
	*now = now.Add(transientWindow / 2)
	replyProc(s, procLookup, dir, "b", StatusJukebox)
	replyProc(s, procLookup, dir, "b", StatusOK)
	*now = now.Add(transientWindow/2 + time.Second)
	if got := replyProc(s, procLookup, dir, "a", StatusJukebox); got != StatusIO {
		t.Errorf("child a after a sibling failed and recovered: %v, want IO", got)
	}
}
