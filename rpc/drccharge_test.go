package rpc

import (
	"bytes"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/xdr"
)

// TestAnAnswerIsKeptForMaxAgeAndAHitDoesNotRenewIt: a retransmission found
// after MaxAge runs again, and hits before then do not make the answer younger
// (Linux RC_EXPIRE).
func TestAnAnswerIsKeptForMaxAgeAndAHitDoesNotRenewIt(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{MaxAge: time.Minute})
	if d := NewReplyCache(ReplyCacheLimits{}); d.maxAge != DefaultReplyCacheMaxAge {
		t.Fatalf("default maxAge = %v", d.maxAge)
	}
	clock := time.Unix(1000, 0)
	c.now = func() time.Time { return clock }
	k := dkey("10.0.0.1", 1)
	put(t, c, k, 4)
	for range 2 {
		clock = clock.Add(20 * time.Second)
		if _, role := c.begin(k); role != drcHit {
			t.Fatalf("at %v: role = %d, want hit", clock, role)
		}
	}
	// Hit at 20 s and 40 s: at 60 s the answer is MaxAge old, however
	// recently used.
	clock = clock.Add(20 * time.Second)
	ent, role := c.begin(k)
	if role != drcOwner {
		t.Fatalf("an answer MaxAge old: role = %d, want owner (run again)", role)
	}
	if st := c.Stats(); st.Entries != 0 || st.InProgress != 1 || st.Bytes != 0 {
		t.Fatalf("stats = %+v: the expired answer was not forgotten", st)
	}
	c.finish(ent, StatusSuccess, nil)
}

// TestAnAnswerKeepRefusesRunsAgain: a retry of a call whose answer Keep
// refused (NFS3ERR_JUKEBOX) runs the procedure again, and so does a copy that
// was waiting for it.
func TestAnAnswerKeepRefusesRunsAgain(t *testing.T) {
	var runs atomic.Int32
	s := &Server{ReplyCache: NewReplyCache(ReplyCacheLimits{})}
	k := dkey("10.0.0.1", 1)
	proc := counter(&runs, StatusSuccess)
	keepNone := func([]byte) bool { return false }
	for i := range 3 {
		out, _, _ := s.executeOnce(&k, keepNone, proc, callHeader{xid: 1}, "",
			xdr.NewDecoder(nil), xdr.NewEncoder(nil), nil, nil, authNone, nil, 0, 0)
		if want := []byte{0, 0, 0, byte(i + 1)}; !bytes.HasSuffix(out, want) {
			t.Fatalf("retry %d answered %x, want a fresh run ending %x", i, out, want)
		}
	}
	if st := s.ReplyCache.Stats(); st.Entries != 0 || st.InProgress != 0 || st.Hits != 0 {
		t.Fatalf("stats = %+v, want nothing kept", st)
	}
	// Keep sees the answer, and what it accepts is kept.
	var seen []byte
	keepAll := func(b []byte) bool { seen = bytes.Clone(b); return true }
	s.executeOnce(&k, keepAll, proc, callHeader{xid: 1}, "",
		xdr.NewDecoder(nil), xdr.NewEncoder(nil), nil, nil, authNone, nil, 0, 0)
	if !bytes.Equal(seen, []byte{0, 0, 0, 4}) || s.ReplyCache.Stats().Entries != 1 {
		t.Fatalf("Keep saw %x; stats %+v", seen, s.ReplyCache.Stats())
	}
}

// TestAnAnswerItsSizeClassCannotHoldIsNotKept: MaxReply is capped to fit the
// byte bound, but the copy kept is rounded up to the allocator's size class.
func TestAnAnswerItsSizeClassCannotHoldIsNotKept(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{Bytes: drcOverhead + 44})
	ent, _ := c.begin(dkey("10.0.0.1", 1))
	c.finish(ent, StatusSuccess, make([]byte, 44)) // kept as 48 bytes
	if ent.kept || c.Stats() != (ReplyCacheStats{}) {
		t.Fatalf("an answer charged past the bound was kept: %+v", c.Stats())
	}
}

// TestTheChargeCoversWhatAnEntryHolds judges the byte bound with the heap, not
// with the cache's own counters: a full cache, each answer from another client
// (the worst case: a client's state is allocated per entry), must hold no
// more than it is charged, or the 4 MiB of DefaultReplyCacheBytes is a
// multiple of itself in memory.
func TestTheChargeCoversWhatAnEntryHolds(t *testing.T) {
	const n = DefaultReplyCacheEntries
	for _, size := range []int{0, 4, 136, 300, 1000} {
		keys := make([]drcKey, n)
		for i := range keys {
			keys[i] = drcKey{client: drcClient{addr: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})}, xid: uint32(i)}
		}
		body := make([]byte, size)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		c := NewReplyCache(ReplyCacheLimits{Bytes: 1 << 40})
		for _, k := range keys {
			ent, role := c.begin(k)
			if role != drcOwner {
				t.Fatalf("begin = %d, want owner", role)
			}
			c.finish(ent, StatusSuccess, body)
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		st := c.Stats()
		runtime.KeepAlive(c)
		runtime.KeepAlive(keys)
		t.Logf("answer %4d B: %d B per entry in the heap, %d charged", size, used/n, st.Bytes/n)
		if st.Entries != n || used > st.Bytes {
			t.Errorf("answer %d B: %d entries hold %d B of heap, charged %d", size, st.Entries, used, st.Bytes)
		}
	}
}
