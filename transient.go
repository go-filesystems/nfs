package nfs

import (
	"crypto/sha256"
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

// transientMax bounds how many objects are tracked at once. Past it a new
// failing object is not tracked: it answers IO at once, so the bound on the
// retries holds however many objects fail.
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

// transients remembers since when each object has been answering a transient
// error.
type transients struct {
	mu    sync.Mutex
	since map[transientKey]transientSpan
	n     atomic.Int64 // len(since), readable without mu
}

// failing notes one more transient failure of the object and reports whether it
// has lasted longer than [transientWindow] since its FIRST failure, or the table
// is full. The bound is absolute from that first failure, not sliding: a retry
// slower than the window must not restart it. A run is forgotten only after a
// much longer silence, [transientForget], so a failure long after an earlier
// one is not an old failure that never cleared.
func (t *transients) failing(export uint64, path string) (expired bool) {
	now := transientClock()
	t.mu.Lock()
	defer t.mu.Unlock()
	k := keyOf(export, path)
	sp, ok := t.since[k]
	if ok && now.Sub(sp.last) > transientForget {
		ok = false
	}
	if !ok {
		if _, held := t.since[k]; !held && len(t.since) >= transientMax {
			t.sweep(now)
			if len(t.since) >= transientMax {
				return true
			}
		}
		if t.since == nil {
			t.since = make(map[transientKey]transientSpan)
		}
		t.since[k] = transientSpan{now, now}
		t.n.Store(int64(len(t.since)))
		return false
	}
	sp.last = now
	t.since[k] = sp
	return now.Sub(sp.first) > transientWindow
}

// sweep forgets every run that was not seen for longer than [transientForget].
func (t *transients) sweep(now time.Time) {
	for k, sp := range t.since {
		if now.Sub(sp.last) > transientForget {
			delete(t.since, k)
		}
	}
	t.n.Store(int64(len(t.since)))
}

// recovered forgets the object: it was read. It is on the path of every
// successful read, so it takes no lock while nothing fails.
func (t *transients) recovered(export uint64, path string) {
	if t.n.Load() == 0 {
		return
	}
	t.mu.Lock()
	delete(t.since, keyOf(export, path))
	t.n.Store(int64(len(t.since)))
	t.mu.Unlock()
}

// bound is THE place a JUKEBOX gets its window. Every producer of NFS3ERR_JUKEBOX
// (a Stat, a Times, a listing, an identity read, and, at the dispatcher, every
// procedure's reply) passes the status through here with the key of what failed:
// a status other than JUKEBOX is returned as it is, a JUKEBOX is returned as it
// is until the object has failed for longer than [transientWindow], and as
// NFS3ERR_IO from then on. A hard mount retries a JUKEBOX for ever; nothing may
// answer one that has no end.
func (t *transients) bound(export uint64, key string, st Status) Status {
	if st == StatusJukebox && t.failing(export, key) {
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
