package rpc

import (
	"container/list"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/go-filesystems/nfs/xdr"
)

// The duplicate request cache (DRC).
//
// An ONC RPC client that hears nothing sends the call again with the SAME xid:
// after a timeout, after a reconnect (a new connection, usually from a new
// port), or both. A procedure that is not idempotent must not run twice for one
// call: a REMOVE retransmitted after it succeeded would answer NFS3ERR_NOENT, a
// WRITE retransmitted after a later WRITE to the same bytes would put the old
// bytes back, a SETATTR of the size would truncate what was written since (RFC
// 1813 §4.5 and "Improving the Performance and Correctness of an NFS Server",
// Juszczak, USENIX 1989, which every NFS server's cache follows since).
//
// The cache keeps, for the procedures a [Program] lists in Cached, the answer a
// call got, keyed by who sent it and what it said, and answers a retransmission
// with that answer instead of running the procedure again. A retransmission that
// arrives while the first copy still runs (on another connection: on one
// connection, calls with no range run one after the other) waits for it and
// gets the same answer. The Linux server keys its cache on the xid, procedure,
// version, transport, the client's address AND port, the length and a checksum
// of the first bytes of the arguments (fs/nfsd/nfscache.c,
// nfsd_cache_key_cmp); it does not hash the credential. This cache differs on
// both: the port is left out, because a client that reconnects comes back from
// another one, and the credential and proven principal are in, so that an
// answer is never replayed to another caller behind the same address.
//
// An answer is kept for at most [ReplyCacheLimits.MaxAge] after the call was
// answered, and a hit does not make it younger (Linux: RC_EXPIRE, 120 s). An
// answer that asks the client to try again ([Program.Keep]) is not kept.
//
// What is kept is the procedure's own accept status and result bytes, before
// any RPCSEC_GSS wrapping: the reply is encoded again around them with the xid
// and the verifier of the retransmission, which is byte for byte the first reply
// under AUTH_NONE and AUTH_UNIX, and a reply the client can verify under
// RPCSEC_GSS, whose verifier signs a sequence number each retransmission
// changes (RFC 2203 §5.3.3.1).
//
// The cache is bounded three ways (see [ReplyCacheLimits]): entries, bytes and
// entries per client, so that one client sending calls with fresh xids evicts
// its own oldest answers and not everyone else's. A call still running is never
// evicted, and a call that finds no room runs uncached, as it would without a
// cache.

// Defaults of [ReplyCacheLimits].
const (
	// DefaultReplyCacheEntries is the most answers kept. The Linux server keeps
	// at least 1024 and scales with memory.
	DefaultReplyCacheEntries = 4096
	// DefaultReplyCacheBytes bounds the memory the kept answers hold: each is
	// charged its bytes and drcOverhead, so 4096 answers of a few hundred
	// bytes reach this bound before the bound on entries.
	DefaultReplyCacheBytes = 4 << 20
	// DefaultReplyCacheMaxAge is how long an answer is kept after its call was
	// answered: Linux's RC_EXPIRE. A client retransmits within its timeout
	// (60 s at most for Linux, timeo=600), long before that.
	DefaultReplyCacheMaxAge = 120 * time.Second
	// DefaultReplyCachePerClient is the most answers kept for one client
	// address: a quarter of the cache, so that four busy clients share it and
	// one cannot take it all.
	DefaultReplyCachePerClient = DefaultReplyCacheEntries / 4
	// DefaultReplyCacheMaxReply is the largest answer kept. The answers of the
	// procedures worth caching (wcc_data, a handle and attributes) are a few
	// hundred bytes.
	DefaultReplyCacheMaxReply = 8 << 10
)

// drcSumBytes is how much of the arguments the key's checksum covers, besides
// their length. A WRITE's handle, offset and count, and the start of its data,
// are in it; hashing a megabyte for every WRITE would cost more than it tells.
const drcSumBytes = 4096

// drcOverhead is what one entry is charged on top of the capacity of its
// answer: the key and its map slot, the entry, its channel, its two list
// elements, and the state of its client (an entry per client is the worst
// case). Measured with the heap, not with the cache's own counters, by
// TestTheChargeCoversWhatAnEntryHolds: about 730 bytes on 64-bit platforms.
const drcOverhead = 1024

// ReplyCacheLimits bounds a [ReplyCache]. A zero field means its default.
type ReplyCacheLimits struct {
	// Entries is the most answers kept. A negative value disables the cache:
	// every call runs.
	Entries int
	// Bytes bounds what the kept answers hold, each charged its length and a
	// fixed overhead.
	Bytes int64
	// PerClient is the most answers kept (and calls in progress tracked) for
	// one client address.
	PerClient int
	// MaxReply is the largest answer kept; a larger one is answered and
	// forgotten.
	MaxReply int
	// MaxAge is how long an answer is kept after its call was answered; a
	// retransmission found later runs again. A hit does not make it younger.
	MaxAge time.Duration
}

// ReplyCache is a duplicate request cache: see the comment at the top of
// drc.go. Make one with [NewReplyCache]; it is safe for concurrent use, and one
// cache may serve several [Server]s.
type ReplyCache struct {
	off                  bool
	entries, perClient   int
	maxReply             int
	maxBytes             int64
	maxAge               time.Duration
	now                  func() time.Time // time.Now; a test's clock
	mu                   sync.Mutex
	m                    map[drcKey]*drcEntry
	lru                  list.List // completed entries, oldest first
	clients              map[drcClient]*drcClientState
	bytes                int64
	inProgress           int
	hits, waits, refused uint64
}

// ReplyCacheStats is what a [ReplyCache] holds and has done.
type ReplyCacheStats struct {
	// Entries is the answers kept; InProgress the calls running under the
	// cache; Bytes what the answers are charged.
	Entries, InProgress int
	Bytes               int64
	// Hits counts retransmissions answered from the cache, Waits those that
	// waited for the first copy, Refused calls that ran uncached because the
	// cache had no room for them.
	Hits, Waits, Refused uint64
}

type drcClient struct {
	addr  netip.Addr
	other string // the address of a non-IP transport
}

type drcClientState struct {
	n   int       // entries of this client, in progress or complete
	lru list.List // its completed entries, oldest first
}

type drcKey struct {
	client                drcClient
	xid, prog, vers, proc uint32
	sum                   [sha256.Size]byte
}

type drcEntry struct {
	key  drcKey
	done chan struct{} // closed when the call has an answer or was given up
	// Set before done is closed, read only after: kept says st and body are
	// the answer; false is a call given up (it panicked) or not kept.
	kept bool
	st   Status
	body []byte
	at   time.Time     // when the answer was recorded
	all  *list.Element // in ReplyCache.lru
	own  *list.Element // in its client's lru
}

// NewReplyCache returns a cache bounded by l.
func NewReplyCache(l ReplyCacheLimits) *ReplyCache {
	c := &ReplyCache{
		off:       l.Entries < 0,
		entries:   orDefault(l.Entries, DefaultReplyCacheEntries),
		perClient: orDefault(l.PerClient, DefaultReplyCachePerClient),
		maxReply:  orDefault(l.MaxReply, DefaultReplyCacheMaxReply),
		maxBytes:  l.Bytes,
		maxAge:    l.MaxAge,
		now:       time.Now,
		m:         map[drcKey]*drcEntry{},
		clients:   map[drcClient]*drcClientState{},
	}
	if c.maxBytes <= 0 {
		c.maxBytes = DefaultReplyCacheBytes
	}
	if c.maxAge <= 0 {
		c.maxAge = DefaultReplyCacheMaxAge
	}
	// An answer the byte bound can never hold is not kept at all.
	if int64(c.maxReply)+drcOverhead > c.maxBytes {
		c.maxReply = int(c.maxBytes - drcOverhead)
	}
	return c
}

func orDefault(n, def int) int {
	if n <= 0 {
		return def
	}
	return n
}

// Stats reports what the cache holds and has done.
func (c *ReplyCache) Stats() ReplyCacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ReplyCacheStats{
		Entries: c.lru.Len(), InProgress: c.inProgress, Bytes: c.bytes,
		Hits: c.hits, Waits: c.waits, Refused: c.refused,
	}
}

type drcRole int

const (
	drcRun    drcRole = iota // run uncached
	drcOwner                 // run, then finish or abandon the entry
	drcHit                   // the entry holds the answer
	drcWaiter                // wait for done, then ask again
)

// begin looks k up and says what the caller does.
func (c *ReplyCache) begin(k drcKey) (*drcEntry, drcRole) {
	if c.off {
		return nil, drcRun
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ent, ok := c.m[k]; ok {
		select {
		case <-ent.done:
			if c.now().Sub(ent.at) >= c.maxAge {
				// Too old to be a retransmission: the call is run again.
				c.drop(ent)
				break
			}
			c.hits++
			// Recently used: it moves to the end of both lists. Its age
			// stays what it is.
			c.lru.MoveToBack(ent.all)
			c.clients[k.client].lru.MoveToBack(ent.own)
			return ent, drcHit
		default:
			c.waits++
			return ent, drcWaiter
		}
	}
	cs := c.clients[k.client]
	if cs == nil {
		cs = &drcClientState{}
	}
	// Room for the client first, from its own oldest answer, then room in the
	// cache, from the oldest of all; a call in progress is never evicted.
	if cs.n >= c.perClient && !c.evict(cs.lru.Front()) ||
		len(c.m) >= c.entries && !c.evict(c.lru.Front()) {
		c.refused++
		return nil, drcRun
	}
	ent := &drcEntry{key: k, done: make(chan struct{})}
	c.m[k] = ent
	c.clients[k.client] = cs
	cs.n++
	c.inProgress++
	return ent, drcOwner
}

// evict drops the completed entry at el, reporting false when there is none.
// c.mu is held.
func (c *ReplyCache) evict(el *list.Element) bool {
	if el == nil {
		return false
	}
	c.drop(el.Value.(*drcEntry))
	return true
}

// drop forgets a completed entry. c.mu is held.
func (c *ReplyCache) drop(ent *drcEntry) {
	delete(c.m, ent.key)
	c.lru.Remove(ent.all)
	cs := c.clients[ent.key.client]
	cs.lru.Remove(ent.own)
	c.bytes -= chargeOf(ent.body)
	c.forgetClient(ent.key.client, cs)
}

func (c *ReplyCache) forgetClient(k drcClient, cs *drcClientState) {
	if cs.n--; cs.n == 0 {
		delete(c.clients, k)
	}
}

// finish records the answer of the call ent was made for, and wakes whoever
// waits for it. body is copied.
func (c *ReplyCache) finish(ent *drcEntry, st Status, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(ent.done)
	c.inProgress--
	if len(body) > c.maxReply {
		c.release(ent)
		return
	}
	kept := append([]byte(nil), body...)
	charge := chargeOf(kept)
	if charge > c.maxBytes {
		// MaxReply fits the bound, but the size class it is rounded to may not.
		c.release(ent)
		return
	}
	for c.bytes+charge > c.maxBytes && c.evict(c.lru.Front()) {
	}
	ent.kept, ent.st, ent.body, ent.at = true, st, kept, c.now()
	ent.all = c.lru.PushBack(ent)
	ent.own = c.clients[ent.key.client].lru.PushBack(ent)
	c.bytes += charge
}

// chargeOf is what an entry holding body is charged against the byte bound:
// the capacity append gave it (the allocator's size class) and drcOverhead.
func chargeOf(body []byte) int64 { return int64(cap(body)) + drcOverhead }

// abandon gives up the entry of a call that has no answer (it panicked) or an
// answer not kept ([Program.Keep]): its waiters ask again, and one of them
// runs it.
func (c *ReplyCache) abandon(ent *drcEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inProgress--
	c.release(ent)
	close(ent.done)
}

// release forgets an entry in progress. c.mu is held.
func (c *ReplyCache) release(ent *drcEntry) {
	delete(c.m, ent.key)
	c.forgetClient(ent.key.client, c.clients[ent.key.client])
}

// clientOf is the part of a remote address that a client keeps across a
// reconnection: the IP address, without the port.
func clientOf(a net.Addr) drcClient {
	switch a := a.(type) {
	case *net.TCPAddr:
		return drcClient{addr: a.AddrPort().Addr().Unmap()}
	case *net.UDPAddr:
		return drcClient{addr: a.AddrPort().Addr().Unmap()}
	case nil:
		return drcClient{}
	}
	return drcClient{other: a.Network() + " " + a.String()}
}

// admits is [Program.Admit] for a call: true when the program has none.
func admits(prog *Program, h callHeader, principal string, state *tls.ConnectionState, args *xdr.Decoder, remote net.Addr) bool {
	if prog.Admit == nil {
		return true
	}
	d := *args // a copy: the procedure decodes the original
	return prog.Admit(&Call{
		XID: h.xid, Prog: h.prog, Vers: h.vers, Proc: h.proc,
		Cred: h.cred, Principal: principal, Args: &d, Remote: remote, TLS: state,
	})
}

// drcKeyOf is the key of a call: who sent it (the client address, the
// credential of AUTH_NONE and AUTH_UNIX, the proven principal, whether it came
// over TLS) and what it said (xid, procedure, the length of the arguments and
// their first drcSumBytes). args is what the procedure will decode, after any
// RPCSEC_GSS unwrapping; it is read, not consumed.
//
// An RPCSEC_GSS credential is left out of the checksum: it carries a sequence
// number that every retransmission changes (RFC 2203 §5.3.3.1). Its principal
// is in.
func drcKeyOf(h callHeader, principal string, state *tls.ConnectionState, args *xdr.Decoder, remote net.Addr) drcKey {
	k := drcKey{client: clientOf(remote), xid: h.xid, prog: h.prog, vers: h.vers, proc: h.proc}
	sum := sha256.New()
	var w [4]byte
	word := func(v uint32) {
		binary.BigEndian.PutUint32(w[:], v)
		sum.Write(w[:])
	}
	bytes := func(b []byte) {
		word(uint32(len(b)))
		sum.Write(b)
	}
	word(h.cred.Flavor)
	if h.cred.Flavor == AuthNull || h.cred.Flavor == AuthUnix {
		bytes(h.cred.Body)
	}
	bytes([]byte(principal))
	tlsBit := uint32(0)
	if state != nil {
		tlsBit = 1
	}
	word(tlsBit)
	rest := args.Rest()
	word(uint32(len(rest)))
	sum.Write(rest[:min(len(rest), drcSumBytes)])
	sum.Sum(k.sum[:0])
	return k
}

// replyCache is the server's cache: [Server.ReplyCache], or one with the
// default limits made on first use.
func (s *Server) replyCache() *ReplyCache {
	if s.ReplyCache != nil {
		return s.ReplyCache
	}
	if c := s.drc.Load(); c != nil {
		return c
	}
	s.drc.CompareAndSwap(nil, NewReplyCache(ReplyCacheLimits{}))
	return s.drc.Load()
}

// executeOnce is execute under the duplicate request cache when k is not nil:
// the procedure runs once per key, and every copy of the call is answered what
// that run answered.
func (s *Server) executeOnce(k *drcKey, keep func([]byte) bool, proc Proc, h callHeader, principal string, d *xdr.Decoder, e *xdr.Encoder,
	remote net.Addr, state *tls.ConnectionState, verf Auth, wrap func([]byte) []byte, base, results int) ([]byte, bool, error) {
	if k == nil {
		return s.execute(proc, h, principal, d, e, remote, state, verf, wrap, base, results)
	}
	c := s.replyCache()
	for {
		ent, role := c.begin(*k)
		switch role {
		case drcRun:
			return s.execute(proc, h, principal, d, e, remote, state, verf, wrap, base, results)
		case drcWaiter:
			// The first copy holds its call token and runs: it ends.
			<-ent.done
			continue
		case drcHit:
			// Only a kept answer is found: one that was not is out of the
			// map before its waiters wake.
			if ent.st == StatusSuccess {
				e.Fixed(ent.body)
			}
			return s.finishReply(ent.st, h, e, verf, wrap, base, results)
		}
		return s.runOwner(c, ent, keep, proc, h, principal, d, e, remote, state, verf, wrap, base, results)
	}
}

// runOwner runs the call that made ent and records its answer, unless keep
// refuses it. A panic out of it (invoke answers a procedure's own) gives the
// entry up before it goes on.
func (s *Server) runOwner(c *ReplyCache, ent *drcEntry, keep func([]byte) bool, proc Proc, h callHeader, principal string, d *xdr.Decoder, e *xdr.Encoder,
	remote net.Addr, state *tls.ConnectionState, verf Auth, wrap func([]byte) []byte, base, results int) ([]byte, bool, error) {
	finished := false
	defer func() {
		if !finished {
			c.abandon(ent)
		}
	}()
	st := s.invoke(proc, &Call{
		XID: h.xid, Prog: h.prog, Vers: h.vers, Proc: h.proc,
		Cred: h.cred, Principal: principal, Args: d, Res: e, Remote: remote,
		TLS: state,
	})
	var body []byte
	if st == StatusSuccess {
		body = e.Bytes()[results:]
	}
	finished = true
	if st == StatusSuccess && keep != nil && !keep(body) {
		c.abandon(ent)
	} else {
		c.finish(ent, st, body)
	}
	return s.finishReply(st, h, e, verf, wrap, base, results)
}
