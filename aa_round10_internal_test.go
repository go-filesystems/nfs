package nfs

import (
	"strconv"
	"testing"
	"time"
)

// cycleKeys makes n objects fail once per simulated second, in the same order
// each round, for rounds rounds, and returns the first round (counted from 0)
// at which each object was answered IO, or -1.
func cycleKeys(t *testing.T, n, rounds int) []int {
	t.Helper()
	var tr transients
	now := time.Unix(7_000_000, 0)
	withClock(t, &now)
	names := make([]string, n)
	for i := range names {
		names[i] = "/o" + strconv.Itoa(i)
	}
	first := make([]int, n)
	for i := range first {
		first[i] = -1
	}
	for r := 0; r < rounds; r++ {
		for i, name := range names {
			if tr.failing(1, name) && first[i] < 0 {
				first[i] = r
			}
		}
		now = now.Add(time.Second)
	}
	return first
}

// One object more than the table holds, all failing every second: evicting the
// longest unseen row must not hand every returning object a fresh window, or
// none would ever reach IO and a hard mount would retry JUKEBOX for ever.
func TestTransientBoundHoldsOnATableOneTooSmall(t *testing.T) {
	first := cycleKeys(t, transientMax+1, 40)
	limit := int(transientWindow/time.Second) + 2
	for i, r := range first {
		if r < 0 || r > limit {
			t.Fatalf("object %d reached IO at round %d, want within %d", i, r, limit)
		}
	}
}

// Twenty times the table: the bound holds for a large population too.
func TestTransientBoundHoldsOnALargePopulation(t *testing.T) {
	first := cycleKeys(t, 20*transientMax, 40)
	limit := int(transientWindow/time.Second) + 2
	for i, r := range first {
		if r < 0 || r > limit {
			t.Fatalf("object %d reached IO at round %d, want within %d", i, r, limit)
		}
	}
}

// The watermark forgets: a run dropped long ago leaves nothing behind, so a new
// object on a full table after a long silence starts a fresh window.
func TestTransientOverflowWatermarkIsForgotten(t *testing.T) {
	var tr transients
	now := time.Unix(8_000_000, 0)
	withClock(t, &now)
	for i := 0; i < transientMax+1; i++ {
		tr.failing(1, "/o"+strconv.Itoa(i))
	}
	now = now.Add(transientForget + time.Second)
	// every row is silent for longer than the forget time: dropping one leaves
	// no age behind, and the newcomer begins its own window.
	if tr.failing(1, "/late") {
		t.Fatal("a newcomer after a long silence inherited a dead run's age")
	}
	if got, ok := spanOf(&tr, 1, "/late"); !ok || !got.first.Equal(now) {
		t.Errorf("newcomer span %v ok=%v, want first=%v", got, ok, now)
	}
}

// The watermark keeps the OLDEST first failure: a later drop with a younger
// first must not move it forward.
func TestTransientWatermarkKeepsTheOldestFirst(t *testing.T) {
	var tr transients
	now := time.Unix(9_000_000, 0)
	withClock(t, &now)
	for i := 0; i < transientMax; i++ {
		tr.failing(1, "/o"+strconv.Itoa(i))
	}
	start := now
	now = now.Add(time.Second)
	tr.failing(1, "/a") // drops /o0 (first = start): the watermark is start
	tr.recovered(1, "/a")
	now = now.Add(9 * time.Second)
	tr.failing(1, "/young") // room in the table: its own first, younger than start
	// Refresh every other row so /young is the one longest unseen.
	for i := 1; i < transientMax; i++ {
		tr.failing(1, "/o"+strconv.Itoa(i))
	}
	now = now.Add(time.Second)
	tr.failing(1, "/c") // drops /young, whose first is younger than the watermark
	if _, ok := spanOf(&tr, 1, "/young"); ok {
		t.Fatal("the setup did not drop /young")
	}
	if !tr.overflowFirst.Equal(start) {
		t.Errorf("watermark moved to %v, want the oldest first %v", tr.overflowFirst, start)
	}
}

// Round 10, item 2: the rate limit holds on a full table. Every mint there
// evicts, so a client replaying an old handle must not make a walk per request:
// after the first walk, one more is allowed for the eviction, and every other
// replay inside the interval is answered JUKEBOX without walking.
func TestRediscoverRateLimitHoldsOnAFullTable(t *testing.T) {
	walks := 0
	fsys := statFailFS{treeFS: treeFS{dirs: twoTree()}, bad: map[string]error{}, walks: &walks}
	b, e, _, _ := twoOf(t, fsys, "/a/f", "/b/g")
	b.handles.max = 5
	var nobody handleID
	jukebox := 0
	for i := 0; i < 40; i++ {
		for j := 0; j < 5; j++ { // other traffic: every mint evicts
			b.handles.learn(e.id+1, "/o"+strconv.Itoa(i)+"/"+strconv.Itoa(j), objID{})
		}
		if _, st := b.rediscoverSt(e, nobody); st == StatusJukebox {
			jukebox++
		}
	}
	if walks > 2 {
		t.Errorf("%d walks for 40 replays inside the interval, want at most 2", walks)
	}
	if jukebox < 38 {
		t.Errorf("%d replays answered JUKEBOX, want the rest after the walks", jukebox)
	}
	// Past the interval the next replay walks again.
	e.lastWalk = e.lastWalk.Add(-2 * rediscoverInterval)
	before := walks
	b.rediscoverSt(e, nobody)
	if walks != before+1 {
		t.Errorf("past the interval: %d walks, want 1", walks-before)
	}
}

// Round 10, item 3: an answer about the caller is not an answer about the
// object. A caller the export refuses (ACCES), a read-only export (ROFS) or
// PERM, calling on the handle another caller is retrying, must not clear that
// caller's window: it still reaches IO once the window has passed.
func TestCallerRefusalDoesNotClearAnotherCallersWindow(t *testing.T) {
	for _, refusal := range []Status{StatusAccess, StatusROFS, StatusPerm} {
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(10_000_000, 0)
		withClock(t, &now)
		fh := []byte("fh")
		if got := replyProc(s, procRead, fh, "", StatusJukebox); got != StatusJukebox {
			t.Fatalf("%v: first retry %v, want JUKEBOX", refusal, got)
		}
		now = now.Add(20 * time.Second)
		if got := replyProc(s, procRead, fh, "", refusal); got != refusal {
			t.Fatalf("%v: the refused caller got %v", refusal, got)
		}
		now = now.Add(11 * time.Second) // 31 s since the accepted caller's first JUKEBOX
		if got := replyProc(s, procRead, fh, "", StatusJukebox); got != StatusIO {
			t.Errorf("%v: the accepted caller got %v, want IO: a refused caller cleared its window", refusal, got)
		}
	}
}
