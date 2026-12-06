package nfs

import (
	"container/list"
	"crypto/sha256"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"
)

// transientWindow is how long one object may keep answering NFS3ERR_JUKEBOX
// because its driver cannot give an identity right now. JUKEBOX makes a client
// retry, and a hard mount retries for ever, so an object whose identity never
// comes (a failure that is not going to clear) would hang its callers without
// end. Past the window the answer is NFS3ERR_IO: an error a client reports,
// never NFS3ERR_STALE (which says the object is gone) and never an identity made
// up from the fallback (which would change the handle when the driver recovers).
const transientWindow = 30 * time.Second

// transientForget is the silence after which a run of failures is forgotten and
// the next failure starts a fresh window. It is several windows, so a client
// that retries every transientWindow+1 s still meets the bound.
const transientForget = 10 * transientWindow

// transientMax bounds how many objects are tracked at once. Past it the object
// that has gone longest without failing is dropped to make room, in O(1) with no
// sweep, and the age of the oldest run dropped is kept (see transients). What
// that guarantees, exactly:
//   - While the table is not full, every object gets its own window from its
//     first failure, and IO once that window has passed.
//   - While it is full, a failure that misses the table joins the oldest run
//     dropped within transientForget, so a dropped object that returns is not
//     given a fresh window: JUKEBOX ends with IO no later than transientWindow
//     after the oldest first failure still running.
//   - The price is fairness, in two forms. With more than transientMax objects
//     failing at once for longer than a window, a new failing object may be
//     answered IO at its first failure. And a row that stops failing is NOT
//     removed (only a definite answer to the same handle, procedure and child, or eviction, removes
//     it): it is kept until it is evicted, or forgotten at its next failure
//     after transientForget, so a new object can be answered IO for up to
//     transientForget (300 s) after an overload ends, and a failure in a
//     directory that failed less than transientForget ago continues that run
//     instead of starting a window.
//   - A row follows one child (see transientEntry): a client that retries a
//     failing child less often than every transientWindow can have its run
//     restarted by another child that fails and is answered.
//   - A window is keyed by the OBJECT (the handle and the procedure), never by
//     a name a client chose: a spray of names costs one row, so it cannot fill
//     the table or push other callers' rows out (see [callWindowKey]).
const transientMax = 1024

// transientClock is the clock the window is read from; a test replaces it.
var transientClock = time.Now

// transientKey is a fixed-size key: the table holds a digest of what failed,
// never the bytes themselves, so no caller can make it keep a name of any
// length (a client's name reaches it before the name limit is checked).
type transientKey struct {
	export uint64
	sum    [sha256.Size]byte
}

// keyOf is the only way a key is made.
func keyOf(export uint64, path string) transientKey {
	return transientKey{export, sha256.Sum256([]byte(path))}
}

// transientSpan is when an object first failed in the current run of failures,
// and when it was last seen failing.
type transientSpan struct{ first, last time.Time }

// transientEntry is one row of the table: its key and its span.
type transientEntry struct {
	key transientKey
	transientSpan
	// who is the child whose run the row follows (0 = none, see whoOf): the
	// first one to fail, until it has not failed for a window (whoSeen is when it
	// last did), when the next child to fail takes over. A sibling that fails and
	// is answered therefore cannot end a run that is being retried, and a child
	// that is never retried cannot pin the row.
	who     uint64
	whoSeen time.Time
}

// whoSeed keys whoOf per process, so a client cannot choose two names that
// collide.
var whoSeed = maphash.MakeSeed()

// whoOf is a fixed-size, keyed stand-in for the name a call carries, so the row
// can tell whether a definite answer is about the name that is failing. It is
// never part of the key: names do not make rows. "" is 0 (no name).
func whoOf(name string) uint64 {
	if name == "" {
		return 0
	}
	return maphash.String(whoSeed, name) | 1
}

// transients remembers since when each object has been answering a transient
// error. order lists the rows from the most recently seen failing (front) to
// the least (back), which is the row dropped when the table is full.
//
// overflowFirst and overflowAt are the overflow watermark: the oldest first
// failure among the still-running runs the table has had to drop, and when the
// last one was dropped. A table cannot remember more than transientMax objects,
// but it can remember how old the oldest dropped run was, and an object that
// comes back after being dropped (or any new object while the table is
// overflowing) inherits that age, so the run it was in goes on instead of
// starting afresh.
type transients struct {
	mu            sync.Mutex
	since         map[transientKey]*list.Element // of *transientEntry
	order         list.List
	n             atomic.Int64 // len(since), readable without mu
	overflowFirst time.Time
	overflowAt    time.Time
}

// failing notes one more transient failure of the object and reports whether it
// has lasted longer than [transientWindow] since its FIRST failure. The bound is
// absolute from that first failure, not sliding: a retry slower than the window
// must not restart it. A run is forgotten only after a much longer silence,
// [transientForget], so a failure long after an earlier one is not an old
// failure that never cleared.
func (t *transients) failing(export uint64, path string) (expired bool) {
	return t.failingBy(export, path, 0)
}

// failingBy is failing with the child name (see [whoOf]) the call carried; the
// row remembers the latest one, and the name is not part of the key.
func (t *transients) failingBy(export uint64, path string, who uint64) (expired bool) {
	now := transientClock()
	t.mu.Lock()
	defer t.mu.Unlock()
	k := keyOf(export, path)
	if el, ok := t.since[k]; ok {
		en := el.Value.(*transientEntry)
		if now.Sub(en.last) > transientForget {
			en.first = now // silent for long: a fresh run
			en.who, en.whoSeen = who, now
		} else if en.who == who {
			en.whoSeen = now
		} else if en.who == 0 || now.Sub(en.whoSeen) > transientWindow {
			en.who, en.whoSeen = who, now // the followed child is not being retried
		}
		en.last = now
		t.order.MoveToFront(el)
		return now.Sub(en.first) > transientWindow
	}
	if t.since == nil {
		t.since = make(map[transientKey]*list.Element)
	}
	first := now
	if len(t.since) >= transientMax {
		old := t.order.Back()
		dropped := old.Value.(*transientEntry)
		delete(t.since, dropped.key)
		t.order.Remove(old)
		t.noteDropped(now, dropped)
		// The table is full: this object comes in on a table that is
		// overflowing, so it joins the oldest run dropped, if one is still on.
		if now.Sub(t.overflowAt) <= transientForget {
			first = t.overflowFirst
		}
	}
	t.since[k] = t.order.PushFront(&transientEntry{k, transientSpan{first, now}, who, now})
	t.n.Store(int64(len(t.since)))
	return now.Sub(first) > transientWindow
}

// noteDropped keeps the age of a run the table had to drop while it was still
// running (seen within transientForget). A run silent for longer was over, and
// leaves nothing behind. The watermark only ever keeps the OLDEST first
// failure, because that is the one that bounds every dropped run; it is
// forgotten after transientForget without a drop.
func (t *transients) noteDropped(now time.Time, dropped *transientEntry) {
	if now.Sub(dropped.last) > transientForget {
		return
	}
	if now.Sub(t.overflowAt) > transientForget || dropped.first.Before(t.overflowFirst) {
		t.overflowFirst = dropped.first
	}
	t.overflowAt = now
}

// recovered forgets the object: it was read. It is on the path of every
// successful read, so it takes no lock while nothing fails.
func (t *transients) recovered(export uint64, path string) {
	t.recoveredBy(export, path, 0)
}

// recoveredBy forgets the object when the definite answer is about what is
// failing: the row has no name, or both name the same child. A call whose name
// is empty (who 0, answered INVAL without the driver) clears no named row. A sibling's answer leaves a failing child's window running, so a hard
// mount cannot be kept in JUKEBOX by alternating names.
func (t *transients) recoveredBy(export uint64, path string, who uint64) {
	if t.n.Load() == 0 {
		return
	}
	t.mu.Lock()
	k := keyOf(export, path)
	if el, ok := t.since[k]; ok && (el.Value.(*transientEntry).who == 0 || el.Value.(*transientEntry).who == who) {
		t.order.Remove(el)
		delete(t.since, k)
	}
	t.n.Store(int64(len(t.since)))
	t.mu.Unlock()
}

// bound is THE place a JUKEBOX gets its window. Every producer of NFS3ERR_JUKEBOX
// (a Stat, a Times, a listing, an identity read, and, at the dispatcher, every
// procedure's reply) passes the status through here with the key of what failed:
// a status other than JUKEBOX is returned as it is, a JUKEBOX is returned as it
// is until the object has failed for longer than [transientWindow], and as
// NFS3ERR_IO from then on. A hard mount retries a JUKEBOX for ever; nothing may
// answer one that has no end. The bound holds with the table full too, because
// a failure that misses a full table inherits the age of the oldest run dropped
// (see [transientMax]); only fairness is given up, under overload.
func (t *transients) bound(export uint64, key string, st Status) Status {
	if st == StatusJukebox && t.failing(export, key) {
		return StatusIO
	}
	return st
}

// boundBy is bound for a call that names a child (see [whoOf]).
func (t *transients) boundBy(export uint64, key string, who uint64, st Status) Status {
	if st == StatusJukebox && t.failingBy(export, key, who) {
		return StatusIO
	}
	return st
}

// idle reports that nothing is being tracked as failing.
func (t *transients) idle() bool { return t.n.Load() == 0 }

// listKey and fhWindowKey keep the windows of a directory listing and of a file
// handle apart from the window of a path's Stat in the same table.
func listKey(path string) string   { return "\x00list:" + path }
func fhWindowKey(fh []byte) string { return "\x00fh:" + string(fh) }

func timesKey(path string) string { return "\x00times:" + path }
