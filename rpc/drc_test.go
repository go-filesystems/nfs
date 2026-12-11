package rpc

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/xdr"
)

// The duplicate request cache: a retransmission of a cached procedure is
// answered what the first copy was answered and runs nothing.

// cachedServer starts a server whose procedures in cached are under the cache.
func cachedServer(t *testing.T, s *Server, procs map[uint32]Proc, cached ...uint32) string {
	t.Helper()
	s.ErrorLog = log.New(io.Discard, "", 0)
	set := map[uint32]bool{}
	for _, p := range cached {
		set[p] = true
	}
	s.Register(&Program{Prog: testProg, Vers: testVers, Procs: procs, Cached: set})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	t.Cleanup(func() {
		s.Close()
		<-done
	})
	return ln.Addr().String()
}

// counter answers how many times it ran, or answers st when it is not success.
func counter(n *atomic.Int32, st Status) Proc {
	return func(c *Call) Status {
		v := n.Add(1)
		if st != StatusSuccess {
			c.Res.Uint32(99) // rewound by the server
			return st
		}
		c.Res.Uint32(uint32(v))
		return StatusSuccess
	}
}

func TestARetransmissionIsAnsweredFromTheCache(t *testing.T) {
	var cached, plain, bad atomic.Int32
	s := &Server{}
	addr := cachedServer(t, s, map[uint32]Proc{
		1: counter(&cached, StatusSuccess),
		2: counter(&plain, StatusSuccess),
		3: counter(&bad, StatusGarbageArgs),
	}, 1, 3)
	args := []byte{0, 0, 0, 5}
	// exchange dials a new connection each time: the retransmissions come
	// from another port, as after a reconnection.
	first := exchange(t, addr, callMsg(9, 2, testProg, testVers, 1, AuthNull, nil, args))
	again := exchange(t, addr, callMsg(9, 2, testProg, testVers, 1, AuthNull, nil, args))
	if !bytes.Equal(first, again) {
		t.Fatalf("retransmission answered %x, first copy %x", again, first)
	}
	if n := cached.Load(); n != 1 {
		t.Fatalf("cached procedure ran %d times, want 1", n)
	}
	// Another xid is another call.
	exchange(t, addr, callMsg(10, 2, testProg, testVers, 1, AuthNull, nil, args))
	// Other arguments under the same xid are another call too.
	exchange(t, addr, callMsg(9, 2, testProg, testVers, 1, AuthNull, nil, []byte{0, 0, 0, 6}))
	if n := cached.Load(); n != 3 {
		t.Fatalf("cached procedure ran %d times, want 3", n)
	}
	// A procedure that is not listed runs every time.
	exchange(t, addr, callMsg(9, 2, testProg, testVers, 2, AuthNull, nil, args))
	exchange(t, addr, callMsg(9, 2, testProg, testVers, 2, AuthNull, nil, args))
	if n := plain.Load(); n != 2 {
		t.Fatalf("uncached procedure ran %d times, want 2", n)
	}
	// A failure is an answer too, and is given again as it was.
	b1 := exchange(t, addr, callMsg(11, 2, testProg, testVers, 3, AuthNull, nil, args))
	b2 := exchange(t, addr, callMsg(11, 2, testProg, testVers, 3, AuthNull, nil, args))
	if st, code, _ := replyOf(t, b2); st != msgAccepted || code != stGarbageArgs || !bytes.Equal(b1, b2) {
		t.Fatalf("failure retransmitted = %x (%d, %d), first %x", b2, st, code, b1)
	}
	if n := bad.Load(); n != 1 {
		t.Fatalf("failing procedure ran %d times, want 1", n)
	}
	if st := s.replyCache().Stats(); st.Hits != 2 || st.Entries != 4 || st.InProgress != 0 {
		t.Fatalf("stats = %+v, want 2 hits, 4 entries, none in progress", st)
	}
}

func TestARetransmissionWhileTheFirstCopyRunsWaitsForItsAnswer(t *testing.T) {
	g := newGate()
	var runs atomic.Int32
	s := &Server{}
	addr := cachedServer(t, s, map[uint32]Proc{
		1: func(c *Call) Status {
			runs.Add(1)
			g.proc(c)
			c.Res.Uint32(7)
			return StatusSuccess
		},
	}, 1)
	// Cleanups run last first: a test that fails while the procedure is held
	// releases it before the server's Close waits for it.
	var once sync.Once
	release := func() { once.Do(func() { close(g.release) }) }
	t.Cleanup(release)
	a, b := dialRPC(t, addr), dialRPC(t, addr)
	a.send(5, 1, nil)
	waitStart(t, g)
	b.send(5, 1, nil)
	noStart(t, g, "retransmission on a second connection")
	release()
	if x := a.recv(); x != 5 {
		t.Fatalf("first copy answered xid %d", x)
	}
	if x := b.recv(); x != 5 {
		t.Fatalf("retransmission answered xid %d", x)
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("ran %d times, want 1", n)
	}
	if st := s.replyCache().Stats(); st.Waits != 1 || st.Hits != 1 {
		t.Fatalf("stats = %+v, want one wait then one hit", st)
	}
}

func TestADisabledCacheRunsEveryCopy(t *testing.T) {
	var n atomic.Int32
	s := &Server{ReplyCache: NewReplyCache(ReplyCacheLimits{Entries: -1})}
	addr := cachedServer(t, s, map[uint32]Proc{1: counter(&n, StatusSuccess)}, 1)
	exchange(t, addr, callMsg(9, 2, testProg, testVers, 1, AuthNull, nil, nil))
	exchange(t, addr, callMsg(9, 2, testProg, testVers, 1, AuthNull, nil, nil))
	if got := n.Load(); got != 2 {
		t.Fatalf("ran %d times, want 2", got)
	}
	if st := s.ReplyCache.Stats(); st != (ReplyCacheStats{}) {
		t.Fatalf("stats = %+v, want nothing", st)
	}
}

func TestTheDefaultCacheIsMadeOnce(t *testing.T) {
	s := &Server{}
	c := s.replyCache()
	if c != s.replyCache() || c.entries != DefaultReplyCacheEntries || c.perClient != DefaultReplyCachePerClient ||
		c.maxReply != DefaultReplyCacheMaxReply || c.maxBytes != DefaultReplyCacheBytes {
		t.Fatalf("default cache = %+v", c)
	}
	// Once made, the default cache is returned as it is: nothing is built again.
	if n := testing.AllocsPerRun(100, func() { s.replyCache() }); n != 0 {
		t.Fatalf("replyCache allocates %v times per call once made, want 0", n)
	}
}

func TestEvictingNothingReportsFalse(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{})
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("evict(nil) panicked: %v", r)
		}
	}()
	c.mu.Lock()
	ok := c.evict(nil)
	c.mu.Unlock()
	if ok {
		t.Fatal("evict(nil) = true, want false")
	}
}

func dkey(ip string, xid uint32) drcKey {
	return drcKey{client: drcClient{addr: netip.MustParseAddr(ip)}, xid: xid}
}

// put runs one call through the cache, its answer n bytes long.
func put(t *testing.T, c *ReplyCache, k drcKey, n int) {
	t.Helper()
	ent, role := c.begin(k)
	if role != drcOwner {
		t.Fatalf("begin(%v) = %d, want owner", k, role)
	}
	c.finish(ent, StatusSuccess, make([]byte, n))
}

// charged is what an answer n bytes long is charged once kept.
func charged(n int) int64 { return chargeOf(append([]byte(nil), make([]byte, n)...)) }

func has(c *ReplyCache, k drcKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.m[k]
	return ok
}

func TestAClientEvictsItsOwnOldestAnswer(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{Entries: 10, PerClient: 2})
	put(t, c, dkey("10.0.0.1", 1), 4)
	put(t, c, dkey("10.0.0.1", 2), 4)
	put(t, c, dkey("10.0.0.2", 1), 4)
	// A hit makes xid 1 the most recently used of its client.
	if _, role := c.begin(dkey("10.0.0.1", 1)); role != drcHit {
		t.Fatalf("role = %d, want hit", role)
	}
	put(t, c, dkey("10.0.0.1", 3), 4)
	if !has(c, dkey("10.0.0.1", 1)) || has(c, dkey("10.0.0.1", 2)) || !has(c, dkey("10.0.0.2", 1)) {
		t.Fatal("the client's least recently used answer was not the one evicted")
	}
	if st := c.Stats(); st.Entries != 3 || st.Bytes != 3*charged(4) {
		t.Fatalf("stats = %+v", st)
	}
}

func TestAFullCacheEvictsTheOldestAnswer(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{Entries: 2, PerClient: 2})
	put(t, c, dkey("10.0.0.1", 1), 0)
	put(t, c, dkey("10.0.0.2", 1), 0)
	put(t, c, dkey("10.0.0.3", 1), 0)
	if has(c, dkey("10.0.0.1", 1)) || !has(c, dkey("10.0.0.3", 1)) {
		t.Fatal("the oldest answer was not the one evicted")
	}
	c.mu.Lock()
	clients := len(c.clients)
	c.mu.Unlock()
	if clients != 2 {
		t.Fatalf("%d clients tracked, want 2: an evicted client's last entry is forgotten", clients)
	}
}

func TestCallsInProgressAreNeverEvicted(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{Entries: 2, PerClient: 1})
	a, _ := c.begin(dkey("10.0.0.1", 1))
	// The client has no completed answer to give up: the call runs uncached.
	if ent, role := c.begin(dkey("10.0.0.1", 2)); role != drcRun || ent != nil {
		t.Fatalf("role = %d, want run", role)
	}
	c.begin(dkey("10.0.0.2", 1))
	// The cache is full of calls in progress.
	if _, role := c.begin(dkey("10.0.0.3", 1)); role != drcRun {
		t.Fatalf("role = %d, want run", role)
	}
	if st := c.Stats(); st.Refused != 2 || st.InProgress != 2 || st.Entries != 0 {
		t.Fatalf("stats = %+v", st)
	}
	c.finish(a, StatusSuccess, nil)
	if st := c.Stats(); st.InProgress != 1 || st.Entries != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestTheByteBoundEvictsTheOldestAnswers(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{Bytes: 2 * charged(100)})
	put(t, c, dkey("10.0.0.1", 1), 100)
	put(t, c, dkey("10.0.0.2", 1), 100)
	put(t, c, dkey("10.0.0.3", 1), 100)
	if has(c, dkey("10.0.0.1", 1)) {
		t.Fatal("the oldest answer was kept past the byte bound")
	}
	if st := c.Stats(); st.Bytes != 2*charged(100) || st.Entries != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestALargeAnswerIsNotKept(t *testing.T) {
	c := NewReplyCache(ReplyCacheLimits{MaxReply: 10})
	ent, _ := c.begin(dkey("10.0.0.1", 1))
	c.finish(ent, StatusSuccess, make([]byte, 11))
	<-ent.done
	if ent.kept || has(c, dkey("10.0.0.1", 1)) {
		t.Fatal("an answer over MaxReply was kept")
	}
	if st := c.Stats(); st != (ReplyCacheStats{}) {
		t.Fatalf("stats = %+v, want nothing", st)
	}
	// The byte bound caps MaxReply: an answer it cannot hold is not kept.
	if c := NewReplyCache(ReplyCacheLimits{Bytes: drcOverhead + 44}); c.maxReply != 44 {
		t.Fatalf("maxReply = %d, want 44", c.maxReply)
	}
}

func TestAnAbandonedCallIsRunByItsWaiter(t *testing.T) {
	var runs atomic.Int32
	s := &Server{ErrorLog: log.New(io.Discard, "", 0), ReplyCache: NewReplyCache(ReplyCacheLimits{})}
	c := s.ReplyCache
	k := dkey("10.0.0.1", 1)
	ent, role := c.begin(k)
	if role != drcOwner {
		t.Fatalf("begin = %d, want owner", role)
	}
	got := make(chan []byte, 1)
	go func() {
		e := xdr.NewEncoder(nil)
		out, _, _ := s.executeOnce(&k, nil, counter(&runs, StatusSuccess), callHeader{xid: 1}, "",
			xdr.NewDecoder(nil), e, nil, nil, authNone, nil, 0, 0)
		got <- out
	}()
	deadline := time.Now().Add(5 * time.Second)
	for c.Stats().Waits == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the second copy never waited for the first")
		}
		runtime.Gosched()
	}
	c.abandon(ent)
	select {
	case out := <-got:
		if !bytes.Equal(out, []byte{0, 0, 0, 1}) {
			t.Fatalf("waiter answered %x", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter of an abandoned call never answered")
	}
	if st := c.Stats(); st.Entries != 1 || st.InProgress != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestACallThatNeverReturnsGivesItsEntryUp(t *testing.T) {
	s := &Server{ReplyCache: NewReplyCache(ReplyCacheLimits{})}
	k := dkey("10.0.0.1", 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// runtime.Goexit is not a panic: invoke does not stop it.
		s.executeOnce(&k, nil, func(*Call) Status { runtime.Goexit(); return StatusSuccess }, callHeader{xid: 1}, "",
			xdr.NewDecoder(nil), xdr.NewEncoder(nil), nil, nil, authNone, nil, 0, 0)
	}()
	wg.Wait()
	if has(s.ReplyCache, k) || s.ReplyCache.Stats().InProgress != 0 {
		t.Fatal("the entry of a call that never returned was kept")
	}
}

func TestClientOfKeepsTheAddressNotThePort(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	cases := []struct {
		a    net.Addr
		want drcClient
	}{
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 700}, drcClient{addr: v4}},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 800}, drcClient{addr: v4}},
		{&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 900}, drcClient{addr: v4}},
		{nil, drcClient{}},
		{&net.UnixAddr{Name: "/run/sock", Net: "unix"}, drcClient{other: "unix /run/sock"}},
	}
	for _, tc := range cases {
		if got := clientOf(tc.a); got != tc.want {
			t.Errorf("clientOf(%v) = %+v, want %+v", tc.a, got, tc.want)
		}
	}
}

func TestTheKeyNamesWhoSentWhat(t *testing.T) {
	args := bytes.Repeat([]byte{1}, drcSumBytes+8)
	base := func() (callHeader, string, bool, []byte) {
		return callHeader{xid: 1, proc: 2, cred: Auth{Flavor: AuthUnix, Body: []byte{1, 2, 3, 4}}}, "", false, args
	}
	keyOf := func(h callHeader, p string, tlsOn bool, a []byte) drcKey {
		d := xdr.NewDecoder(a)
		var st *tls.ConnectionState
		if tlsOn {
			st = &tls.ConnectionState{}
		}
		k := drcKeyOf(h, p, st, d, &net.TCPAddr{IP: net.ParseIP("192.0.2.1")})
		if len(d.Rest()) != len(a) {
			t.Fatal("drcKeyOf consumed the arguments")
		}
		return k
	}
	k0 := keyOf(base())
	if k0 != keyOf(base()) {
		t.Fatal("one call, two keys")
	}
	differ := map[string]func() drcKey{
		"cred body": func() drcKey {
			h, p, s, a := base()
			h.cred.Body = []byte{9, 9, 9, 9}
			return keyOf(h, p, s, a)
		},
		"principal": func() drcKey { h, _, s, a := base(); return keyOf(h, "alice", s, a) },
		"tls":       func() drcKey { h, p, _, a := base(); return keyOf(h, p, true, a) },
		"length":    func() drcKey { h, p, s, a := base(); return keyOf(h, p, s, a[:len(a)-4]) },
		"first bytes": func() drcKey {
			h, p, s, _ := base()
			a := bytes.Clone(args)
			a[drcSumBytes-1] = 2
			return keyOf(h, p, s, a)
		},
	}
	for name, f := range differ {
		if f() == k0 {
			t.Errorf("a different %s gave the same key", name)
		}
	}
	// Past the checksummed bytes only the length counts.
	a := bytes.Clone(args)
	a[drcSumBytes] = 2
	h, p, s, _ := base()
	if keyOf(h, p, s, a) != k0 {
		t.Error("bytes past drcSumBytes changed the key")
	}
	// An RPCSEC_GSS credential changes with every retransmission.
	g1, g2 := Auth{Flavor: 6, Body: []byte{1}}, Auth{Flavor: 6, Body: []byte{2}}
	if keyOf(callHeader{cred: g1}, "p", false, nil) != keyOf(callHeader{cred: g2}, "p", false, nil) {
		t.Error("the RPCSEC_GSS credential body is in the key")
	}
}

// FuzzDRCKey checks that any call has one key, computed without consuming
// its arguments, and that the key tells arguments apart.
func FuzzDRCKey(f *testing.F) {
	f.Add(uint32(1), uint32(AuthUnix), []byte{0, 0, 0, 1}, "", []byte{0, 0, 0, 2})
	f.Add(uint32(2), uint32(6), []byte{}, "alice@REALM", bytes.Repeat([]byte{7}, drcSumBytes+3))
	f.Fuzz(func(t *testing.T, xid, flavor uint32, body []byte, principal string, args []byte) {
		h := callHeader{xid: xid, cred: Auth{Flavor: flavor, Body: body}}
		remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: int(xid % 65536)}
		d := xdr.NewDecoder(args)
		k := drcKeyOf(h, principal, nil, d, remote)
		if len(d.Rest()) != len(args) {
			t.Fatal("drcKeyOf consumed the arguments")
		}
		if k != drcKeyOf(h, principal, nil, xdr.NewDecoder(bytes.Clone(args)), remote) {
			t.Fatal("one call, two keys")
		}
		other := append(bytes.Clone(args), 0)
		if k == drcKeyOf(h, principal, nil, xdr.NewDecoder(other), remote) {
			t.Fatal("longer arguments, same key")
		}
		if len(args) > 0 && len(args) <= drcSumBytes {
			other = bytes.Clone(args)
			other[0] ^= 1
			if k == drcKeyOf(h, principal, nil, xdr.NewDecoder(other), remote) {
				t.Fatal("other arguments, same key")
			}
		}
	})
}

// FuzzReplyCache drives a small cache with a sequence of calls and checks its
// bounds after each step.
func FuzzReplyCache(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Add(bytes.Repeat([]byte{0x81}, 64))
	f.Fuzz(func(t *testing.T, ops []byte) {
		lim := ReplyCacheLimits{Entries: 4, PerClient: 2, Bytes: 3 * (drcOverhead + 16), MaxReply: 24}
		c := NewReplyCache(lim)
		var open []*drcEntry
		for _, op := range ops {
			k := dkey([]string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}[op%3], uint32(op>>2&7))
			switch {
			case op&0x80 != 0 && len(open) > 0:
				ent := open[0]
				open = open[1:]
				if op&0x40 != 0 {
					c.abandon(ent)
				} else {
					c.finish(ent, StatusSuccess, make([]byte, op&31))
				}
			default:
				if ent, role := c.begin(k); role == drcOwner {
					open = append(open, ent)
				}
			}
			c.mu.Lock()
			if len(c.m) > lim.Entries || c.bytes > lim.Bytes || c.lru.Len()+c.inProgress != len(c.m) {
				t.Fatalf("bounds broken: %d entries, %d bytes, %d kept + %d running", len(c.m), c.bytes, c.lru.Len(), c.inProgress)
			}
			n := 0
			for _, cs := range c.clients {
				if cs.n > lim.PerClient || cs.n == 0 {
					t.Fatalf("client holds %d entries", cs.n)
				}
				n += cs.n
			}
			if n != len(c.m) {
				t.Fatalf("clients hold %d entries, the cache %d", n, len(c.m))
			}
			c.mu.Unlock()
		}
	})
}

// TestAFloodOfFreshCallsStaysBounded is the bomb: eight clients send 200 000
// calls with fresh xids and the longest answers kept, many of them left
// running, under a memory limit. The cache keeps to its bounds and refuses (runs
// uncached) what it has no room for.
func TestAFloodOfFreshCallsStaysBounded(t *testing.T) {
	defer setMemoryLimit(64 << 20)()
	lim := ReplyCacheLimits{Entries: 512, PerClient: 128, Bytes: 256 << 10, MaxReply: 4 << 10}
	c := NewReplyCache(lim)
	body := make([]byte, 4<<10)
	var running []*drcEntry
	for i := range 200_000 {
		k := dkey("198.51.100.7", uint32(i))
		k.client.addr = netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 8)})
		ent, role := c.begin(k)
		if role != drcOwner {
			continue
		}
		if i%2 == 0 && len(running) < 1024 {
			running = append(running, ent)
			continue
		}
		c.finish(ent, StatusSuccess, body)
	}
	st := c.Stats()
	if st.Entries+st.InProgress > lim.Entries || st.Bytes > lim.Bytes {
		t.Fatalf("bounds broken: %+v", st)
	}
	if st.Refused == 0 {
		t.Fatal("a flood past the bounds refused nothing")
	}
	for _, ent := range running {
		c.finish(ent, StatusSuccess, nil)
	}
	if st := c.Stats(); st.InProgress != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

// setMemoryLimit sets the Go memory limit and returns what puts it back: a
// cache that kept what it was told not to would fail the test by running out,
// not by taking the host's memory.
func setMemoryLimit(n int64) func() {
	old := debug.SetMemoryLimit(n)
	return func() { debug.SetMemoryLimit(old) }
}
