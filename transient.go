package nfs

import (
	"sync"
	"time"
)

// transientWindow is how long one object (or one rediscovery walk) may keep
// answering NFS3ERR_JUKEBOX because its driver cannot give an identity right
// now. JUKEBOX makes a client retry, and a hard mount retries for ever, so an
// object whose identity never comes (a failure that is not going to clear) would
// hang its callers without end. Past the window the answer is NFS3ERR_IO: an
// error a client reports, never NFS3ERR_STALE (which says the object is gone)
// and never an identity made up from the fallback (which would change the
// handle when the driver recovers).
const transientWindow = 30 * time.Second

// transientMax bounds how many objects are tracked at once. Past it an
// arbitrary one is forgotten, which only restarts its window.
const transientMax = 1024

// transientClock is the clock the window is read from; a test replaces it.
var transientClock = time.Now

// walkKey is the path under which a rediscovery walk is tracked: it is not a
// path an export can hold, as paths start with a slash.
const walkKey = "walk"

type transientKey struct {
	export uint64
	path   string
}

// transients remembers since when each object has been answering a transient
// identity error.
type transients struct {
	mu    sync.Mutex
	since map[transientKey]time.Time
}

// failing notes one more transient failure of the object and reports whether it
// has lasted longer than [transientWindow].
func (t *transients) failing(export uint64, path string) (expired bool) {
	now := transientClock()
	t.mu.Lock()
	defer t.mu.Unlock()
	k := transientKey{export, path}
	first, ok := t.since[k]
	if !ok {
		if t.since == nil {
			t.since = make(map[transientKey]time.Time)
		}
		if len(t.since) >= transientMax {
			for old := range t.since {
				delete(t.since, old)
				break
			}
		}
		t.since[k] = now
		return false
	}
	return now.Sub(first) > transientWindow
}

// recovered forgets the object: its identity was read.
func (t *transients) recovered(export uint64, path string) {
	t.mu.Lock()
	delete(t.since, transientKey{export, path})
	t.mu.Unlock()
}
