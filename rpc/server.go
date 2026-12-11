package rpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-filesystems/inflight"
	"github.com/go-filesystems/nfs/xdr"
)

// Status is an ONC RPC accept_stat: the answer a procedure gives about
// whether it could be dispatched at all. It says nothing about whether the
// operation succeeded — NFS reports that inside the results, so a
// "file not found" is a [StatusSuccess] RPC carrying NFS3ERR_NOENT.
type Status uint32

// Accept statuses a procedure may return.
const (
	// StatusSuccess means the results have been encoded.
	StatusSuccess Status = Status(stSuccess)
	// StatusProcUnavail means the procedure number is not implemented.
	StatusProcUnavail Status = Status(stProcUnavail)
	// StatusGarbageArgs means the arguments did not decode.
	StatusGarbageArgs Status = Status(stGarbageArgs)
	// StatusSystemErr means the server failed for a reason the protocol
	// has no way to describe.
	StatusSystemErr Status = Status(stSystemErr)
)

// Call is one in-flight remote procedure call.
//
// Args and Res are valid only for the duration of the procedure: both alias
// per-connection buffers that the next call will reuse.
type Call struct {
	// XID is the client's transaction id, echoed in the reply.
	XID uint32
	// Prog, Vers and Proc identify the procedure.
	Prog, Vers, Proc uint32
	// Cred is the raw credential. It is unauthenticated; see [UnixCred].
	Cred Auth
	// Principal is who the client PROVED itself to be, or empty when nothing
	// proved anything.
	//
	// Two things can set it. RPCSEC_GSS sets it per call, from the context
	// the client established. Otherwise — AUTH_NONE and AUTH_UNIX only — it
	// is the identity [Server.CertPrincipal] derived from the connection's
	// verified TLS client certificate, if one is configured and it answered.
	// An RPCSEC_GSS principal always wins over the certificate, which is what
	// draft-cel-nfsv4-rpc-tls-othername requires.
	//
	// Empty and "root" are different answers. A procedure that treats an
	// unauthenticated call as anonymous is making a policy decision, and it
	// should make it deliberately rather than by reading Cred.UID.
	Principal string
	// Args decodes the procedure arguments.
	Args *xdr.Decoder
	// Res encodes the procedure results.
	Res *xdr.Encoder
	// Remote is the client's address, for export access checks.
	Remote net.Addr
	// TLS is the connection's TLS state, or nil when the call arrived in
	// the clear. A procedure that must not serve an unprotected caller has
	// to look: nothing else distinguishes the two.
	TLS *tls.ConnectionState
	// Reached is set by a procedure once it has consulted the object it was
	// called on (the backend answered about it). An answer given before that
	// point, from argument validation, a size cap, a name check, or a handle
	// that is not the keyed one, says nothing about the object, so a wrapper
	// that tracks the object's health must not take it as a verdict on it.
	// Opt-in on purpose: a procedure that forgets it loses only an early end
	// to a run of failures, never ends another caller's.
	Reached bool
	// Held is a bit set a program's procedures keep for the resources they
	// hold across a call (a lock, say): rpc never reads it. The program's
	// own wrapper around a procedure reads it back when the procedure
	// unwinds by panic, and releases what is still recorded, so a procedure
	// that panics cannot leave a lock held for every later call.
	Held uint32
}

// Proc is a procedure implementation.
type Proc func(*Call) Status

// Program is one RPC program at one version.
type Program struct {
	// Prog is the program number (100003 for NFS, 100005 for MOUNT).
	Prog uint32
	// Vers is the program version.
	Vers uint32
	// Procs maps procedure numbers to implementations. A missing entry is
	// answered PROC_UNAVAIL, which is what a client needs to hear to fall
	// back rather than hang.
	Procs map[uint32]Proc
	// Ranges says, for a procedure whose calls may run beside others, what
	// part of which file a call touches (a READ or a WRITE, to the NFS layer).
	// It is given a COPY of the decoder positioned at the procedure's
	// arguments, so reading them costs the procedure nothing, and reports
	// false for a call it cannot make sense of, which then runs alone and
	// fails in order. Two calls on one key whose ranges overlap, a write among
	// them, run in arrival order; every procedure with no entry runs alone,
	// after everything before it has been answered.
	Ranges map[uint32]func(args xdr.Decoder) (inflight.Span, bool)
	// Cached lists the procedures whose answers the duplicate request cache
	// keeps (see [ReplyCache]): those that must not run twice for one call,
	// because running them again answers differently or undoes what a later
	// call did. A retransmission of such a call is answered what the first
	// copy was answered.
	Cached map[uint32]bool
	// Admit, when set, judges a call of a Cached procedure before the cache
	// is consulted. A call it refuses runs uncached, so the procedure itself
	// answers it (with its own refusal). The cache answers a retransmission
	// without running anything, so a per-call authorisation that the
	// procedure would have made must be made here, or a caller the server
	// refuses now could be given an answer made for an earlier caller. Admit
	// is given a COPY of the decoder positioned at the arguments; it must
	// not write results, and must be safe for concurrent use.
	Admit func(c *Call) bool
	// Keep, when set, says whether the successful answer body of a Cached
	// procedure is kept. An answer that tells the client to try again later
	// (NFS3ERR_JUKEBOX) must not be: the client retries with the SAME xid, and
	// a kept answer would be replayed to every retry without the procedure
	// ever running again. An answer not kept is forgotten, and a copy waiting
	// for it runs the procedure itself.
	Keep func(body []byte) bool
}

// maxRecordDefault caps one RPC record. NFSv3 WRITE is the only procedure
// whose request approaches it: 1 MiB of data (the wtmax the NFS layer
// advertises) plus its arguments and credentials, well under 2 MiB, so a
// larger record is malformed or hostile. The buffer grows as bytes arrive,
// so the cap is not an allocation a client can ask for by announcing it. The cap is applied to the
// accumulated size of a multi-fragment record, not to each fragment, because
// otherwise a client could send unlimited 1-byte fragments.
const maxRecordDefault = 2 << 20

// Defaults for the connection limits on [Server]. Each is generous for an
// NFS client and finite for anyone else.
const (
	// DefaultIdleTimeout is how long a connection may sit without delivering
	// a complete record. A Linux client closes its own idle transport after
	// five minutes and reconnects on demand, so a server that does the same
	// costs a well-behaved client nothing.
	DefaultIdleTimeout = 5 * time.Minute
	// DefaultHandshakeTimeout bounds the TLS handshake after STARTTLS.
	DefaultHandshakeTimeout = 30 * time.Second
	// DefaultMaxConns caps concurrent connections. A client uses one (the
	// Linux nconnect option at most 16), so this is room for hundreds of
	// clients while refusing the thousands of sockets a flood would open.
	DefaultMaxConns = 1024
	// DefaultMaxInFlight is how many calls one connection may have in progress
	// at once. The Linux client keeps a slot table per transport that grows to
	// 65536 entries at most and in practice a few dozen are busy.
	DefaultMaxInFlight = 32
	// DefaultMaxInFlightTotal is the ceiling across ALL connections. It counts
	// calls, not bytes: what the records of those calls may hold is
	// [DefaultMaxRecordBytes], and each call in flight holds besides at most
	// one reply (a READ, 1 MiB of data).
	DefaultMaxInFlightTotal = 128
	// DefaultMaxRecordBytes is the budget, in bytes, of the record buffers
	// larger than a connection's own 8 KiB that calls hold across ALL
	// connections, from the moment a record outgrows 8 KiB until its call has
	// run. It is DefaultMaxInFlightTotal WRITEs of 1 MiB with a quarter to
	// spare, so a full house of real calls never waits for it, and 128 hostile
	// records of 2 MiB cannot be held at once: the 81st waits, and is dropped
	// at its RecordTimeout.
	DefaultMaxRecordBytes = 160 << 20
	// DefaultRecordTimeout bounds how long the rest of a record may take to
	// arrive once its first byte has: the call holds a slot and a token of the
	// server-wide budget meanwhile.
	DefaultRecordTimeout = 30 * time.Second
)

// readChunk is the least a record buffer grows by at a time. The buffer never
// grows by what a fragment header CLAIMS, only by what has arrived: a header
// is four bytes anyone can send, and trusting it would let a client that
// sends nothing else make the server allocate a whole record. (The record
// BUDGET is charged what the header claims, which costs no memory.)
const readChunk = 4096

// lastFragment is the high bit of a record-marking header.
const lastFragment uint32 = 0x8000_0000

// ErrServerClosed is returned by Serve after Close.
var ErrServerClosed = errors.New("rpc: server closed")

// errRecordTooLarge reports a record over the server's ceiling.
var errRecordTooLarge = errors.New("rpc: record too large")

// errRecordBudget reports a record that could not get its bytes of
// [Server.MaxRecordBytes] before its deadline, or at all.
var errRecordBudget = errors.New("rpc: no room in the record budget")

// Server dispatches RPC calls arriving on a TCP listener.
//
// Calls on one connection are decoded one at a time, in arrival order, and a
// procedure that declares what it touches ([Program.Ranges]) then runs beside
// the others, up to [Server.MaxInFlight] per connection and
// [Server.MaxInFlightTotal] across the server (both taken before the record is
// read). Replies leave as they are ready: an ONC RPC client matches a reply to
// its call by xid (RFC 5531), as the Linux client does with the dozens of calls
// it keeps outstanding on a transport. A call that declares nothing is a
// barrier: it waits for every earlier call to be answered and runs alone, which
// is what keeps a [github.com/go-filesystems/interface.Filesystem], whose
// calls are documented as safe beside each other only for ReadAt, correct.
// The mechanism is [github.com/go-filesystems/inflight]; MaxInFlight -1 is the
// one-call-at-a-time server of v0.10 and before.
type Server struct {
	// MaxRecord caps one RPC record in bytes. Zero means maxRecordDefault.
	MaxRecord int

	// TLS, when set, makes this server answer the AUTH_TLS probe (RFC 9289)
	// and upgrade the connection. Nil means the probe is answered the way
	// any unknown flavour is, which is what tells a client not to try.
	//
	// It does NOT make TLS required. A client that never probes is served
	// in the clear, and [Call.TLS] is how a procedure can tell the
	// difference — a server that treated the two alike would be offering a
	// guarantee it does not keep.
	//
	// Set it before Serve.
	TLS *tls.Config

	// Auth evaluates one further credential flavour — RPCSEC_GSS is the
	// reason it exists. Nil means AUTH_NULL and AUTH_UNIX and nothing else,
	// which is this server's behaviour when nobody asks for more.
	//
	// Set it before Serve: it is read without a lock on every call.
	Auth Authenticator

	// CertPrincipal, when set, names the caller from the TLS client
	// certificate, for calls whose flavour proves nothing by itself
	// (AUTH_NONE and AUTH_UNIX). See [Call.Principal].
	//
	// It is called ONCE per connection, right after the handshake, with the
	// first chain crypto/tls VERIFIED — leaf first. A certificate that was
	// merely presented is never passed: with a [tls.Config] whose ClientAuth
	// does not verify (RequestClientCert, RequireAnyClientCert) there is no
	// verified chain, the function is not called, and the principal stays
	// empty. Returning ok=false, or an empty principal, also leaves it empty.
	//
	// The answer belongs to the connection it was computed on and to nothing
	// else: it lives in that connection's goroutine and dies with it.
	//
	// Set it before Serve.
	CertPrincipal func(chain []*x509.Certificate) (principal string, ok bool)

	// IdleTimeout closes a connection that has not delivered a complete
	// record for this long, and bounds how long writing one reply may take in
	// all (each 64 KiB of it must also be taken within RecordTimeout).
	// Zero means [DefaultIdleTimeout]; a negative value disables it.
	//
	// It is also what bounds a client that trickles a record one byte at a
	// time: the whole record must arrive within one IdleTimeout.
	//
	// Set it before Serve.
	IdleTimeout time.Duration

	// HandshakeTimeout bounds the TLS handshake that follows a STARTTLS
	// reply. Zero means [DefaultHandshakeTimeout]; a negative value disables
	// it. Without a bound, a client that is answered STARTTLS and then says
	// nothing holds its connection, and its goroutine, for ever.
	//
	// Set it before Serve.
	HandshakeTimeout time.Duration

	// MaxConns caps the connections served at once; one accepted past the
	// cap is closed immediately. Zero means [DefaultMaxConns]; a negative
	// value removes the cap.
	//
	// Set it before Serve.
	MaxConns int

	// MaxInFlight is how many calls one connection may have in progress at
	// once. Zero means [DefaultMaxInFlight]; a negative value means 1, the
	// one-call-at-a-time behaviour of v0.10 and before.
	//
	// Set it before Serve.
	MaxInFlight int

	// MaxInFlightTotal caps the calls in progress across every connection.
	// Zero or less means [DefaultMaxInFlightTotal]. A call takes its share
	// before its record is read and gives it back when its reply is written,
	// so a client that does not read its replies keeps its calls counted, as
	// it would keep a knfsd thread -- until RecordTimeout: a connection that
	// has not taken the next 64 KiB of a reply by then is closed.
	//
	// Set it before Serve.
	MaxInFlightTotal int

	// MaxRecordBytes caps the bytes of record buffers held by calls across
	// every connection: a call is charged each fragment of its record, whole,
	// once the record has filled the 8 KiB a connection keeps -- not on the
	// size a fragment announces alone, which costs a client four bytes --
	// and is credited when it has run (or its record
	// failed, or its connection ended, a panic included). Zero or less means
	// [DefaultMaxRecordBytes]. A record that holds nothing yet and finds no
	// room waits, without reading further, so the peer waits in the
	// transport's window; it is dropped with its connection when
	// RecordTimeout passes first. A record that already holds a part takes
	// the room there is for its next fragment, whoever is waiting, and is
	// dropped at once when there is none: it would
	// otherwise wait for records that wait for it. A record larger than the
	// whole budget is refused.
	//
	// A record sent in several fragments may hold up to a quarter more than
	// its size while it arrives (its buffer grows by steps that do not follow
	// the size of the fragments), so a budget below 1.25 times MaxRecord can
	// refuse such a record that one fragment would have carried.
	//
	// MaxInFlightTotal counts calls and this counts their bytes: the first
	// alone lets every call hold a record of MaxRecord bytes, twice what a
	// WRITE needs. Raise the two together.
	//
	// Set it before Serve.
	MaxRecordBytes int64

	// RecordTimeout bounds how long the rest of a record may take once its
	// first byte has arrived, and how long a client may take over each
	// 64 KiB of a reply (the whole reply has IdleTimeout at the most). Zero
	// means [DefaultRecordTimeout]; a negative value disables it, and a reply
	// then has IdleTimeout whole.
	//
	// Set it before Serve.
	RecordTimeout time.Duration

	// ErrorLog receives what the server cannot report to a client — a
	// procedure that panicked, for one. Nil means the log package's
	// standard logger.
	//
	// Set it before Serve.
	ErrorLog *log.Logger

	// ReplyCache is the duplicate request cache of the procedures each
	// [Program] lists in Cached. Nil means one with the default limits, made
	// on first use; a cache made with a negative Entries disables it.
	//
	// Set it before Serve.
	ReplyCache *ReplyCache
	drc        atomic.Pointer[ReplyCache] // the default one, when ReplyCache is nil

	mu       sync.Mutex
	programs map[uint64]*Program
	conns    map[net.Conn]struct{}
	ln       net.Listener
	closed   bool
	wg       sync.WaitGroup
	pool     *inflight.Pool // made by the first connection, from MaxInFlightTotal

	records *inflight.Budget   // made with pool, from MaxRecordBytes
	ctx     context.Context    // done at Close: wakes a record waiting for records
	cancel  context.CancelFunc // of ctx
}

// inflightPool returns the server-wide budget and range set, made on first use
// so that the fields above can be set any time before Serve.
func (s *Server) inflightPool() *inflight.Pool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	return s.pool
}

// initLocked makes what every connection shares. s.mu is held.
func (s *Server) initLocked() {
	if s.pool != nil {
		return
	}
	n := s.MaxInFlightTotal
	if n <= 0 {
		n = DefaultMaxInFlightTotal
	}
	s.pool, _ = inflight.NewPool(n) // n is at least 1
	b := s.MaxRecordBytes
	if b <= 0 {
		b = DefaultMaxRecordBytes
	}
	s.records = inflight.NewBudget(b)
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if s.closed {
		s.cancel()
	}
}

// recordBudget returns the server-wide byte budget of record buffers and the
// context that ends its waits when the server closes.
func (s *Server) recordBudget() (*inflight.Budget, context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	return s.records, s.ctx
}

// charge is the share of [Server.MaxRecordBytes] one call holds: the capacity
// of its record's buffer, when that is not the connection's own small one. It
// belongs to the connection's reader until the call is handed to its runner,
// which then holds a copy and releases it.
type charge struct {
	b        *inflight.Budget
	ctx      context.Context // the server's
	deadline time.Time       // of the record being read; zero means none
	n        int64           // bytes held
}

// grow makes the charge cover a buffer of total bytes. On error the charge is
// unchanged.
//
// A charge that holds nothing takes its turn: it waits for room, behind
// whoever waits already, until the record's deadline or the server's end.
//
// A charge that holds bytes already takes the room there is, whoever is
// waiting: it went through the queue once, and refusing it because somebody
// has queued since would drop a record that fits. When there is no room it
// is refused at once: records that each hold a part of the budget and wait
// for the rest would wait for one another, and all be dropped, where each
// would have fitted in its turn. So a record is charged a whole fragment at a
// time (see readRecord), and waits at most once, empty-handed.
func (c *charge) grow(total int) error {
	n := int64(total) - c.n
	if n <= 0 {
		return nil
	}
	if int64(total) > c.b.Total() {
		// Not even alone: waiting would be waiting for itself.
		return fmt.Errorf("%w: %w", errRecordBudget, inflight.ErrExceedsBudget)
	}
	if c.n > 0 {
		if !c.b.TryExtend(n) {
			return fmt.Errorf("%w: %d bytes held, no room for %d more", errRecordBudget, c.n, n)
		}
	} else if !c.b.TryAcquire(n) {
		ctx := c.ctx
		if !c.deadline.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, c.deadline)
			defer cancel()
		}
		if err := c.b.Acquire(ctx, n); err != nil {
			return fmt.Errorf("%w: %w", errRecordBudget, err)
		}
	}
	c.n += n
	return nil
}

// handOff gives what the charge holds to the caller, who releases it: the
// charge itself holds nothing afterwards, so it cannot be credited twice.
func (c *charge) handOff() charge {
	given := *c
	c.n = 0
	return given
}

// release credits everything the charge holds.
func (c *charge) release() {
	if c.n > 0 {
		c.b.Release(c.n)
		c.n = 0
	}
}

// maxInFlight resolves [Server.MaxInFlight].
func (s *Server) maxInFlight() int {
	switch {
	case s.MaxInFlight == 0:
		return DefaultMaxInFlight
	case s.MaxInFlight < 0:
		return 1
	}
	return s.MaxInFlight
}

// key packs a program/version pair.
func key(prog, vers uint32) uint64 { return uint64(prog)<<32 | uint64(vers) }

// Register adds a program. Registering the same program and version twice
// replaces the earlier one.
func (s *Server) Register(p *Program) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.programs == nil {
		s.programs = make(map[uint64]*Program)
	}
	s.programs[key(p.Prog, p.Vers)] = p
}

// lookup finds a program, and reports whether the program number exists at
// any version — the two answers a client needs to tell PROG_UNAVAIL from
// PROG_MISMATCH.
func (s *Server) lookup(prog, vers uint32) (p *Program, progExists bool, lo, hi uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.programs {
		if uint32(k>>32) != prog {
			continue
		}
		progExists = true
		if lo == 0 || v.Vers < lo {
			lo = v.Vers
		}
		if v.Vers > hi {
			hi = v.Vers
		}
	}
	return s.programs[key(prog, vers)], progExists, lo, hi
}

// Serve accepts connections until Close. It always returns a non-nil error.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrServerClosed
	}
	s.ln = ln
	s.mu.Unlock()

	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return ErrServerClosed
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return ErrServerClosed
		}
		if s.conns == nil {
			s.conns = make(map[net.Conn]struct{})
		}
		if max := s.maxConns(); max > 0 && len(s.conns) >= max {
			// Refused by closing rather than by not accepting: a listener
			// that stops accepting leaves the flood queued in the kernel's
			// backlog, where it still delays every legitimate client.
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.serveConn(c)
		}()
	}
}

// Close stops the listener, drops every live connection and waits for the
// per-connection goroutines to finish.
//
// It drops connections rather than draining them because an NFS client's
// connection is idle-but-open almost all the time: waiting for it to close
// itself would mean waiting for the client to unmount.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	ln := s.ln
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for c := range conns {
		c.Close()
	}
	s.wg.Wait()
	return err
}

// serveConn reads records off one connection until it fails or the server
// closes.
func (s *Server) serveConn(raw net.Conn) {
	// raw is what Close and the connection table know about, and it stays
	// that. c is what this loop reads and writes, and a STARTTLS upgrade
	// REPLACES it — closing or deleting the wrapper instead would leave the
	// entry in the table for a connection nobody can close.
	c := raw
	var cn *inflight.Conn
	// ch is what the record being read or decoded holds of the record budget.
	// It is this loop's until handOff gives it to the call's runner, and every
	// way out of the loop, a panic included, credits what is still here.
	var ch charge
	// held is the slot, and with it the server-wide call token, of that same
	// record: this loop's until the call is handed to cn, and given up on
	// every way out, a panic included. A token lost at each panic of an
	// Authenticator left, after MaxInFlightTotal of them, a server that
	// answered nothing and a Close that never returned.
	var held *inflight.Slot
	defer func() {
		// A panic outside a procedure — in an Authenticator, say — costs
		// this connection and nothing more. The one inside a procedure is
		// caught closer to it, in invoke, and answered.
		if r := recover(); r != nil {
			s.logf("rpc: panic serving %v: %v\n%s", raw.RemoteAddr(), r, debug.Stack())
		}
		ch.release()
		if cn != nil {
			if held != nil {
				cn.Abandon(held)
			}
			// Requests still in flight finish (or fail on the closing stream)
			// before the connection is forgotten.
			cn.Wait()
		}
		raw.Close()
		s.mu.Lock()
		delete(s.conns, raw)
		s.mu.Unlock()
	}()

	var state *tls.ConnectionState
	// peer is the identity the TLS client certificate carries. It is a local
	// of THIS goroutine on purpose: nothing another connection runs can read
	// or overwrite it, so a principal cannot leak from one client to another.
	var peer string
	idle := timeoutOr(s.IdleTimeout, DefaultIdleTimeout)
	record := timeoutOr(s.RecordTimeout, DefaultRecordTimeout)
	if idle > 0 && (record == 0 || idle < record) {
		// The whole record arrives within one IdleTimeout at the most, as it
		// always has.
		record = idle
	}
	w := &connWriter{c: c, raw: raw, idle: idle, window: record}
	// The error is impossible: the writer is not nil, the order is one of the
	// two, and the width is at least 1.
	cn, _ = s.inflightPool().NewConn(w, inflight.AnyOrder, s.maxInFlight())
	records, ctx := s.recordBudget()
	var active atomic.Int32 // calls handed to cn and not yet run
	pr := &prefixed{}
	for {
		if cn.Err() != nil {
			return
		}
		// Wait for the next record to begin BEFORE taking a slot and a token:
		// a connection with nothing to say holds nothing of the server's
		// budget. A timeout while calls are still being worked on is not an
		// idle connection (the client is waiting for them), so it is retried.
		first, err := awaitRecord(c, idle, &active)
		if err != nil {
			return
		}
		sl, err := cn.Begin()
		if err != nil {
			return
		}
		held = sl
		ch = charge{b: records, ctx: ctx}
		if record > 0 {
			// The slot and the token are held while the rest of the record
			// arrives, so the time that takes is bounded on its own, shorter
			// than the idle time: a client that trickles bytes must not be
			// able to hold the server-wide budget for minutes. The same
			// deadline ends a wait for room in the record budget.
			ch.deadline = time.Now().Add(record)
			_ = c.SetReadDeadline(ch.deadline)
		}
		pr.reset(c, first)
		// small is what a slot keeps between calls. A call that needs more
		// borrows it (see borrow) and gives it back once it is done: a
		// connection doing nothing holds no large buffer, however large its
		// last call was.
		if sl.In == nil {
			sl.In = make([]byte, 0, smallBuffer)
		}
		req, err := s.readRecord(pr, sl.In[:0], &ch)
		if err != nil {
			return
		}
		// The reply starts after room for its record mark: see writeRecord.
		res := borrow(markLen)
		if res == nil {
			if cap(sl.Out) < smallBuffer {
				sl.Out = make([]byte, 0, smallBuffer)
			}
			res = sl.Out[:0]
		}
		var later deferred
		reply, startTLS, err := s.handleUpTo(req, res[:markLen], c.RemoteAddr(), state, peer, &later)
		if err != nil {
			// Nothing sensible can be replied to a message that is not
			// even a call, so the connection goes.
			giveBack(req)
			return
		}
		active.Add(1)
		held = nil // cn's from here: it runs, writes and releases
		switch {
		case later.run == nil:
			// Answered without a procedure (a refusal, a probe, a context
			// establishment): in order, alone.
			giveBack(req)
			ch.release()
			reply = fitted(reply)
			cn.Barrier(sl, func(*inflight.Slot) ([]byte, error) {
				defer active.Add(-1)
				setMark(reply)
				return reply, nil
			})
		case later.ranged:
			cn.Go(sl, later.span, s.runner(later.run, req, ch.handOff(), &active))
		default:
			cn.Barrier(sl, s.runner(later.run, req, ch.handOff(), &active))
		}
		if startTLS {
			// The reply saying STARTTLS must be out before anything else
			// happens; RFC 9289 §5.1 has the client send its ClientHello on
			// THIS connection next. Replacing c means every later read and
			// write goes through TLS, including the record framing. Nothing is
			// in flight, so nothing reads w.c while it is replaced.
			cn.Wait()
			upgraded, st, err := upgrade(c, s.TLS, timeoutOr(s.HandshakeTimeout, DefaultHandshakeTimeout))
			if err != nil {
				return
			}
			c, state, w.c = upgraded, st, upgraded
			peer = s.certPrincipal(st)
		}
	}
}

// runner is the work of one call as inflight runs it: the procedure, then the
// record mark. A panic outside the procedure itself (invoke has answered that
// one) ends the connection and not the process. ch is what the record holds of
// the record budget: it is credited once the call has run, panic or not
// (inflight runs every Run it is handed, exactly once).
func (s *Server) runner(run func() []byte, req []byte, ch charge, active *atomic.Int32) inflight.Run {
	return func(*inflight.Slot) (out []byte, err error) {
		defer active.Add(-1)
		defer ch.release()
		defer func() {
			if r := recover(); r != nil {
				s.logf("rpc: panic answering a call: %v\n%s", r, debug.Stack())
				out, err = nil, errPanic
			}
		}()
		out = run()
		giveBack(req)
		out = fitted(out)
		setMark(out)
		return out, nil
	}
}

// fitted returns reply in a buffer of its own size when the one it was built
// in is a lent buffer it fills less than a quarter of, and gives that one
// back. A reply is built in whatever buffer the pool had -- a READ's megabyte
// must not be copied behind a mark, nor allocated anew for each call -- and
// the pool also holds the buffers of the largest records: a reply of four
// bytes then kept 2 MiB, charged to nothing, until the client had read it.
func fitted(reply []byte) []byte {
	if cap(reply) <= smallBuffer || len(reply) > cap(reply)/4 {
		return reply
	}
	own := make([]byte, len(reply))
	copy(own, reply)
	giveBack(reply)
	return own
}

var errPanic = errors.New("rpc: panic answering a call")

// connWriter writes one reply per Write, with its own deadline, and gives the
// reply's buffer back. A failed write closes the connection, which is what
// wakes the reader that is waiting for the next record.
//
// The deadline follows the client's PROGRESS: a reply leaves in steps of
// writeStep bytes, and each step has window (the RecordTimeout) to be taken.
// One deadline of IdleTimeout for the whole reply let a client that read
// nothing hold the call's token, and the reply's buffer, for five minutes: as
// many such clients as the server has tokens, and it answered nobody. A step
// is written whole or the connection goes -- a TLS connection cannot write
// again after a write that timed out, so the progress cannot be measured
// inside one Write. The whole reply still has IdleTimeout at the most.
type connWriter struct {
	c, raw net.Conn
	idle   time.Duration
	window time.Duration // for each step; zero means the reply has idle, whole
}

// writeStep is what a client must take of a reply in each window: with the
// default RecordTimeout, a little over 2 KiB a second.
const writeStep = 64 << 10

func (w *connWriter) Write(p []byte) (int, error) {
	var end time.Time
	if w.idle > 0 {
		// Re-armed for each reply: the procedure's own time must not eat into
		// the time the client is given to read it.
		end = time.Now().Add(w.idle)
	}
	done := 0
	var err error
	for {
		step := p[done:]
		deadline := end
		if w.window > 0 {
			step = step[:min(len(step), writeStep)]
			if d := time.Now().Add(w.window); end.IsZero() || d.Before(end) {
				deadline = d
			}
		}
		if !deadline.IsZero() {
			_ = w.c.SetWriteDeadline(deadline)
		}
		var n int
		n, err = w.c.Write(step)
		done += n
		if err != nil || done >= len(p) {
			break
		}
	}
	giveBack(p)
	if err != nil {
		w.raw.Close()
	}
	return done, err
}

// awaitRecord waits for the first byte of the next record, and returns it.
func awaitRecord(c net.Conn, idle time.Duration, active *atomic.Int32) (byte, error) {
	var b [1]byte
	for {
		if idle > 0 {
			// A deadline error is an ordinary read error: the loop returns
			// and the connection goes, unless calls are still in progress.
			_ = c.SetReadDeadline(time.Now().Add(idle))
		}
		n, err := c.Read(b[:])
		if n == 1 {
			return b[0], nil
		}
		var ne net.Error
		if err == nil || (errors.As(err, &ne) && ne.Timeout() && active.Load() > 0) {
			continue
		}
		return 0, err
	}
}

// prefixed is a reader that hands out one byte already taken from r first.
type prefixed struct {
	r    io.Reader
	b    byte
	have bool
}

func (p *prefixed) reset(r io.Reader, b byte) { p.r, p.b, p.have = r, b, true }

func (p *prefixed) Read(b []byte) (int, error) {
	if p.have && len(b) > 0 {
		b[0], p.have = p.b, false
		return 1, nil
	}
	return p.r.Read(b)
}

// setMark fills the record mark in front of a reply: see writeRecord.
func setMark(rec []byte) {
	binary.BigEndian.PutUint32(rec, lastFragment|uint32(len(rec)-markLen))
}

// timeoutOr resolves a timeout field: zero means the default, a negative
// value means none (returned as zero).
func timeoutOr(d, def time.Duration) time.Duration {
	switch {
	case d == 0:
		return def
	case d < 0:
		return 0
	}
	return d
}

// maxConns resolves [Server.MaxConns]; zero or less from here means no cap.
func (s *Server) maxConns() int {
	switch {
	case s.MaxConns == 0:
		return DefaultMaxConns
	case s.MaxConns < 0:
		return 0
	}
	return s.MaxConns
}

// logf reports through [Server.ErrorLog].
func (s *Server) logf(format string, args ...any) {
	l := s.ErrorLog
	if l == nil {
		l = log.Default()
	}
	l.Output(2, fmt.Sprintf(format, args...))
}

// invoke runs one procedure, and turns a panic in it into SYSTEM_ERR.
//
// A procedure is code this package does not control — the NFS server's, and
// behind it a driver's — and a panic in it would otherwise unwind the
// connection goroutine and, unrecovered, kill the whole process: every
// client of every export, for one bad call. The caller rewinds whatever the
// procedure had encoded before it panicked, exactly as for any failure.
func (s *Server) invoke(p Proc, c *Call) (st Status) {
	defer func() {
		if r := recover(); r != nil {
			s.logf("rpc: panic in program %d version %d procedure %d from %v: %v\n%s",
				c.Prog, c.Vers, c.Proc, c.Remote, r, debug.Stack())
			st = StatusSystemErr
		}
	}()
	return p(c)
}

// certPrincipal asks [Server.CertPrincipal] who a freshly verified TLS peer is.
func (s *Server) certPrincipal(st *tls.ConnectionState) string {
	if s.CertPrincipal == nil || len(st.VerifiedChains) == 0 {
		return ""
	}
	p, ok := s.CertPrincipal(st.VerifiedChains[0])
	if !ok {
		return ""
	}
	return p
}

// readRecord reassembles one RPC record from its fragments, appending to dst.
// A record that outgrows dst's own buffer is charged to ch, each fragment in
// full once the room held is filled, BEFORE a buffer is made or borrowed for
// it. ch stays the caller's, error or not: serveConn credits it on every way
// out.
func (s *Server) readRecord(r io.Reader, dst []byte, ch *charge) ([]byte, error) {
	limit := s.MaxRecord
	if limit <= 0 {
		limit = maxRecordDefault
	}
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return dst, err
		}
		h := binary.BigEndian.Uint32(hdr[:])
		n := int(h &^ lastFragment)
		// The subtraction, not len(dst)+n: on a 32-bit platform that sum
		// wraps for an announced 2 GiB and passes as negative.
		if n > limit-len(dst) {
			return dst, errRecordTooLarge
		}
		// Read the fragment as it arrives, growing the buffer by steps that
		// follow what has already been received, never the size the header
		// announced.
		for n > 0 {
			k := n
			if room := cap(dst) - len(dst); k > room && room > 0 {
				// What is held is filled before anything is asked for. The
				// buffer a record starts in is the connection's own
				// (smallBuffer), so a record is charged nothing until it has
				// sent that much: charged on its mark alone, four bytes held
				// a whole record's share of the budget for RecordTimeout,
				// and a few dozen connections all of it.
				k = room
			} else if k > room {
				// Then the whole fragment is charged, before another byte of
				// it is read or a buffer made for it: from here on the
				// record asks the budget for nothing it could have to wait
				// for while holding a part. The buffer itself still grows
				// only as the bytes arrive, to this size at the most.
				need := len(dst) + n
				if err := ch.grow(need); err != nil {
					return dst, err
				}
				// A buffer a finished call gave back, when one fits the whole
				// fragment: memory that already exists, so not an allocation
				// the client asked for by announcing a size. One much larger
				// than the fragment is left alone: the call is charged what
				// it holds, not what it uses.
				if b := borrow(need); b != nil && cap(b) <= need+need/8 && ch.grow(cap(b)) == nil {
					dst = append(b, dst...)
				} else {
					giveBack(b)
					// Otherwise a new buffer of exactly what has arrived and
					// as much again (at least readChunk), and never more than
					// the fragment needs: append's own growth would round
					// that up by a quarter, uncounted. It is within what the
					// fragment was charged.
					k = min(k, max(readChunk, len(dst)))
					// But, short of the record's last fragment (whose end is
					// the last growth there is, and stays exact), never by
					// less than a quarter of what is held (and readChunk),
					// however small the fragment: every growth
					// copies the whole buffer, so a step the size of the
					// fragment made a record of S bytes in fragments of f
					// cost S*S/2f bytes allocated and copied -- 35 GB for
					// 256 KiB sent a byte at a time. RFC 5531 section 11
					// allows a fragment of any size, zero included, so the
					// cost must not follow it. The room past the fragment
					// is charged before it is made, and a record the budget
					// has no room to grow this way is refused: growing it
					// byte by byte instead is the same cost again.
					grow := k
					if h&lastFragment == 0 {
						// Nothing more is charged when k is already that
						// much: the fragment was charged whole.
						grow = max(k, min(max(readChunk, len(dst)/4), limit-len(dst)))
						if err := ch.grow(len(dst) + grow); err != nil {
							return dst, err
						}
					}
					grown := make([]byte, len(dst), len(dst)+grow)
					copy(grown, dst)
					dst = grown
				}
			}
			start := len(dst)
			dst = dst[:start+k]
			if _, err := io.ReadFull(r, dst[start:]); err != nil {
				return dst[:start], err
			}
			n -= k
		}
		if h&lastFragment != 0 {
			return dst, nil
		}
	}
}

// smallBuffer is what a connection keeps for itself: enough for every call
// but a READ or WRITE of real size.
const smallBuffer = 8 << 10

// buffers holds the buffers finished calls gave back, for the next call that
// needs one, on any connection. It has no New: borrow returns nil rather
// than allocate, so the growth of a record buffer still follows the bytes
// that arrive. The garbage collector empties it of what nobody borrows.
var buffers sync.Pool // of *[]byte

// borrow returns an empty buffer of at least n bytes of capacity that a
// finished call gave back, or nil.
func borrow(n int) []byte {
	p, _ := buffers.Get().(*[]byte)
	if p == nil {
		return nil
	}
	if cap(*p) < n {
		buffers.Put(p)
		return nil
	}
	return (*p)[:0]
}

// giveBack lends b to the next call, unless it is no larger than what a
// connection keeps for itself -- which is how a connection's own small
// buffer is never given away -- or larger than any call needs. The bytes in
// it are never read again: every user of a borrowed buffer appends from
// length zero.
func giveBack(b []byte) {
	if cap(b) <= smallBuffer || cap(b) > 2*maxRecordDefault {
		return
	}
	b = b[:0]
	buffers.Put(&b)
}

// markLen is the size of the record mark in front of every fragment.
const markLen = 4

// writeRecord frames a reply as a single last fragment. rec is the reply
// with markLen bytes of room in front of it, which the mark fills.
//
// The mark and the body go out in one Write. Sending them separately works,
// but a packet capture of a live mount shows it costing an extra segment per
// reply — the 4-byte header goes out alone, and every reply becomes two
// segments the client must reassemble. The room in front is what makes one
// Write possible without copying the body behind a header: for a READ, that
// body is up to a megabyte of file data.
func writeRecord(w io.Writer, rec []byte) error {
	binary.BigEndian.PutUint32(rec, lastFragment|uint32(len(rec)-markLen))
	_, err := w.Write(rec)
	return err
}

// handle turns one request record into one reply record, appended to what
// res already holds. A non-nil error means no reply is possible and the
// connection should be dropped.
//
// peer is the identity of the connection's TLS client certificate, or empty.
func (s *Server) handle(req, res []byte, remote net.Addr, state *tls.ConnectionState, peer string) ([]byte, bool, error) {
	return s.handleUpTo(req, res, remote, state, peer, nil)
}

// handleUpTo is handle, except that when later is not nil and the call reaches
// a procedure, it returns (nil, false, nil) with the procedure's work left in
// later instead of running it.
func (s *Server) handleUpTo(req, res []byte, remote net.Addr, state *tls.ConnectionState, peer string, later *deferred) ([]byte, bool, error) {
	d := xdr.NewDecoder(req)
	e := xdr.AppendEncoder(res)
	base := len(res)
	h, err := decodeCall(d, len(req))
	if err != nil {
		if errors.Is(err, errBadRPCVersion) {
			// The xid was decoded before the version check failed, so the
			// client can be told which versions it should have used.
			encodeDenied(e, h.xid, rjRPCMismatch, rpcVersion, rpcVersion)
			return e.Bytes(), false, nil
		}
		return nil, false, err
	}

	// RFC 9289 §5.1: the probe is a NULL call that asks one question. It is
	// answered before the flavour switch below, because AUTH_TLS is not a
	// credential and has no business being evaluated as one.
	if isTLSProbe(h) {
		if s.TLS == nil {
			// Not refusing it loudly: a client reads the verifier, and one
			// that is not STARTTLS is exactly how RFC 9289 says "no".
			encodeDenied(e, h.xid, rjAuthError, 5, 0)
			return e.Bytes(), false, nil
		}
		encodeAccepted(e, h.xid, stSuccess, Auth{Flavor: AuthNull, Body: starttls})
		return e.Bytes(), true, nil
	}

	// Which flavours this server evaluates, and what it does with the rest.
	// AUTH_NULL and AUTH_UNIX prove nothing and are accepted as they arrive;
	// see [UnixCred] for why "accepted" is not "believed".
	verf, principal := authNone, ""
	var wrap func([]byte) []byte
	switch {
	case h.cred.Flavor == AuthNull || h.cred.Flavor == AuthUnix:
		// draft-cel-nfsv4-rpc-tls-othername: an AUTH_NONE or AUTH_SYS
		// call on a connection whose certificate names someone is executed
		// AS that someone. The uid in the credential is still not believed.
		principal = peer
	case s.Auth != nil && h.cred.Flavor == s.Auth.Flavor():
		dec := s.Auth.Authenticate(&AuthCall{
			XID: h.xid, Prog: h.prog, Vers: h.vers, Proc: h.proc,
			Cred: h.cred, Verf: h.verf, Header: req[:h.credEnd],
			Args: d, Remote: remote,
		})
		if dec.Reject != 0 {
			encodeDenied(e, h.xid, rjAuthError, dec.Reject, 0)
			return e.Bytes(), false, nil
		}
		verf, principal, wrap = dec.Verf, dec.Principal, dec.WrapResults
		if dec.Args != nil {
			// The procedure reads what the authenticator unwrapped, not
			// what arrived: under sec=krb5i the arguments on the wire are
			// an envelope, and handing the procedure the envelope would
			// have it decode a length where it expects a file handle.
			d = dec.Args
		}
		if dec.Reply != nil {
			// Context establishment: the call reached a procedure number but
			// belongs to the flavour, not to the program. Dispatching it
			// would hand NULLPROC a token it has no idea about.
			encodeAccepted(e, h.xid, stSuccess, verf)
			dec.Reply(e)
			return e.Bytes(), false, nil
		}
	default:
		// AUTH_TOOWEAK (auth_stat 5): the client offered a flavour this
		// server cannot evaluate. Saying so lets it retry with AUTH_UNIX
		// instead of retransmitting forever.
		encodeDenied(e, h.xid, rjAuthError, 5, 0)
		return e.Bytes(), false, nil
	}

	prog, progExists, lo, hi := s.lookup(h.prog, h.vers)
	switch {
	case prog != nil:
	case progExists:
		encodeAccepted(e, h.xid, stProgMismatch, authNone)
		e.Uint32(lo)
		e.Uint32(hi)
		return e.Bytes(), false, nil
	default:
		encodeAccepted(e, h.xid, stProgUnavail, authNone)
		return e.Bytes(), false, nil
	}

	proc, ok := prog.Procs[h.proc]
	if !ok {
		encodeAccepted(e, h.xid, stProcUnavail, authNone)
		return e.Bytes(), false, nil
	}

	encodeAccepted(e, h.xid, stSuccess, verf)
	results := e.Len()
	var key *drcKey // the call's key in the duplicate request cache (drc.go)
	if prog.Cached[h.proc] && admits(prog, h, principal, state, d, remote) {
		k := drcKeyOf(h, principal, state, d, remote)
		key = &k
	}
	if later != nil {
		// Everything above ran in the connection's reader, in arrival order:
		// decoding, authentication (an Authenticator keeps per-context state
		// that has to see calls in order) and lookup. What is left is the
		// procedure itself, which the caller may run beside others.
		if r := prog.Ranges[h.proc]; r != nil {
			later.span, later.ranged = r(*d)
		}
		later.run = func() []byte {
			out, _, _ := s.executeOnce(key, prog.Keep, proc, h, principal, d, e, remote, state, verf, wrap, base, results)
			return out
		}
		return nil, false, nil
	}
	return s.executeOnce(key, prog.Keep, proc, h, principal, d, e, remote, state, verf, wrap, base, results)
}

// deferred is what handle leaves for the caller when asked to stop short of
// running the procedure: the work, and what part of which file it touches.
type deferred struct {
	run    func() []byte
	span   inflight.Span
	ranged bool // span says what the call touches; false for a call that may touch anything
}

// execute runs the procedure and finishes the reply.
func (s *Server) execute(proc Proc, h callHeader, principal string, d *xdr.Decoder, e *xdr.Encoder,
	remote net.Addr, state *tls.ConnectionState, verf Auth, wrap func([]byte) []byte, base, results int) ([]byte, bool, error) {
	st := s.invoke(proc, &Call{
		XID: h.xid, Prog: h.prog, Vers: h.vers, Proc: h.proc,
		Cred: h.cred, Principal: principal, Args: d, Res: e, Remote: remote,
		TLS: state,
	})
	return s.finishReply(st, h, e, verf, wrap, base, results)
}

// finishReply finishes the reply of a procedure that answered st, with its
// results (if any) after the header at results.
func (s *Server) finishReply(st Status, h callHeader, e *xdr.Encoder, verf Auth, wrap func([]byte) []byte, base, results int) ([]byte, bool, error) {
	if st != StatusSuccess {
		// Rewind past whatever the procedure had already written. The header
		// is fixed-size and identical for every accept_stat, so re-encoding
		// from the start is exact rather than a patch-up.
		e.Truncate(base)
		encodeAccepted(e, h.xid, uint32(st), verf)
		return e.Bytes(), false, nil
	}
	if wrap != nil {
		// Only a successful reply carries results to wrap. Wrapping an
		// empty body would produce an envelope around nothing, which is
		// not what any client unwraps.
		out := wrap(e.Bytes()[results:])
		e.Truncate(results)
		e.Fixed(out)
	}
	return e.Bytes(), false, nil
}
