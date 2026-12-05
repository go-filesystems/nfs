package nfs

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// Round 9, item 1: the table keeps a fixed-size digest, never the caller's bytes.
func TestTransientKeyIsFixedSize(t *testing.T) {
	small := keyOf(1, "/f")
	huge := keyOf(1, strings.Repeat("n", 1<<20))
	if unsafe.Sizeof(small) != unsafe.Sizeof(huge) {
		t.Fatal("keys differ in size")
	}
	// No field of the key may be a string, slice or pointer: those can hold
	// unbounded bytes outside the struct.
	rt := reflect.TypeOf(small)
	for i := 0; i < rt.NumField(); i++ {
		switch rt.Field(i).Type.Kind() {
		case reflect.String, reflect.Slice, reflect.Pointer, reflect.Map, reflect.Interface:
			t.Errorf("field %s can hold unbounded bytes", rt.Field(i).Name)
		}
	}
	if keyOf(1, "/f") != small || keyOf(2, "/f") == small || keyOf(1, "/g") == small {
		t.Error("the key does not tell objects apart")
	}
}

// A table full of 1 MiB names holds a bounded number of bytes.
func TestTransientTableBytesStayBounded(t *testing.T) {
	var tr transients
	name := strings.Repeat("n", 1<<16)
	for i := 0; i < transientMax; i++ {
		tr.failing(1, name+strconv.Itoa(i))
	}
	per := unsafe.Sizeof(transientKey{}) + unsafe.Sizeof(transientSpan{})
	if got := uintptr(len(tr.since)) * per; got > 1<<20 {
		t.Errorf("%d entries hold %d bytes", len(tr.since), got)
	}
}

// Round 9, item 3: a definite answer that is not OK (NOENT) ends the run too.
func TestDefiniteNonTransientAnswerClearsTheWindow(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 9_100_000)
	dir := []byte("dir")
	replyProc(s, procLookup, dir, "n", StatusNoEnt) // idle table: nothing to clear
	if got := replyProc(s, procLookup, dir, "n", StatusJukebox); got != StatusJukebox {
		t.Fatalf("first JUKEBOX: %v", got)
	}
	*now = now.Add(time.Second)
	replyProc(s, procLookup, dir, "n", StatusNoEnt)
	*now = now.Add(200 * time.Second)
	if got := replyProc(s, procLookup, dir, "n", StatusJukebox); got != StatusJukebox {
		t.Errorf("JUKEBOX after a NOENT: %v, want a fresh JUKEBOX", got)
	}
	// IO is not a verdict: the bound's own answer must not end the run.
	*now = now.Add(transientWindow + time.Second)
	if got := replyProc(s, procLookup, dir, "n", StatusJukebox); got != StatusIO {
		t.Fatalf("past the window: %v, want IO", got)
	}
	replyProc(s, procLookup, dir, "n", StatusIO)
	if got := replyProc(s, procLookup, dir, "n", StatusJukebox); got != StatusIO {
		t.Errorf("an IO ended the run: %v, want IO", got)
	}
	// Another procedure's NOENT on the same handle leaves it alone.
	replyProc(s, procGetAttr, dir, "", StatusNoEnt)
	if got := replyProc(s, procLookup, dir, "n", StatusJukebox); got != StatusIO {
		t.Errorf("another procedure's NOENT ended the run: %v", got)
	}
}

// spanOf reads one row of the table, for the tests.
func spanOf(tr *transients, export uint64, path string) (transientSpan, bool) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	el, ok := tr.since[keyOf(export, path)]
	if !ok {
		return transientSpan{}, false
	}
	return el.Value.(*transientEntry).transientSpan, true
}

// Round 9, item 7: the forget edge. A run silent for EXACTLY transientForget is
// still the same run; one nanosecond more and it is forgotten.
func TestTransientForgetEdgeIsExact(t *testing.T) {
	var tr transients
	now := time.Unix(9_300_000, 0)
	withClock(t, &now)
	start := now
	tr.failing(1, "/f")
	now = now.Add(transientForget)
	tr.failing(1, "/f")
	if sp, _ := spanOf(&tr, 1, "/f"); !sp.first.Equal(start) {
		t.Errorf("a run silent for exactly the forget time was restarted: first=%v", sp.first)
	}
	last := now
	now = now.Add(transientForget + time.Nanosecond)
	tr.failing(1, "/f")
	if sp, _ := spanOf(&tr, 1, "/f"); !sp.first.Equal(now) || sp.first.Equal(last) {
		t.Errorf("a run silent for longer than the forget time was kept: first=%v", sp.first)
	}
	// The window edge: exactly the window is not expired, one nanosecond more is.
	var w transients
	now = time.Unix(9_400_000, 0)
	w.failing(1, "/w")
	now = now.Add(transientWindow)
	if w.failing(1, "/w") {
		t.Error("expired exactly at the window")
	}
	now = now.Add(time.Nanosecond)
	if !w.failing(1, "/w") {
		t.Error("did not expire one nanosecond past the window")
	}
}

// Round 9, Y1: an eviction voids the cached STALE. A complete walk, then the
// table evicts the rows it read (another export mints handles), and the live
// handle that was evicted is found again by a fresh walk, not told STALE.
func TestEvictionVoidsTheCachedStale(t *testing.T) {
	walks := 0
	fsys := statFailFS{treeFS: treeFS{dirs: twoTree()}, bad: map[string]error{}, walks: &walks}
	b, e, _, idG := twoOf(t, fsys, "/a/f", "/b/g")
	b.handles.max = 5 // /, /a, /b, /a/f, /b/g
	clockAt(t, 9_500_000)
	var nobody handleID
	if _, st := b.rediscoverSt(e, nobody); st != StatusStale {
		t.Fatalf("a complete walk for nobody: %v, want STALE", st)
	}
	// Control: with no eviction the cached verdict holds inside the interval.
	if _, st := b.rediscoverSt(e, nobody); st != StatusStale {
		t.Fatalf("a repeated miss: %v, want the cached STALE", st)
	}
	for i := 0; i < 5; i++ {
		b.handles.learn(e.id+1, "/other"+strconv.Itoa(i), objID{})
	}
	if p, st := b.rediscoverSt(e, idG); st != StatusOK || p != "/b/g" {
		t.Errorf("a live handle after the table evicted its row: %q %v, want /b/g OK", p, st)
	}
}
