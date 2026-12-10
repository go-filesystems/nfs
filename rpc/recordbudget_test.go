package rpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/inflight"
)

// roomy is a charge on a budget of its own that no record of a test fills.
func roomy() *charge {
	return &charge{b: inflight.NewBudget(1 << 40), ctx: context.Background()}
}

// oneFragment frames payload as a record of one fragment.
func oneFragment(payload []byte) *bytes.Buffer {
	var rec bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], lastFragment|uint32(len(payload)))
	rec.Write(hdr[:])
	rec.Write(payload)
	return &rec
}

// emptyLentBuffers empties the pool other tests filled, so that a record's
// buffer is the one readRecord makes.
func emptyLentBuffers() {
	for borrow(1) != nil {
	}
}

// waitFull waits for stalled records of size bytes to have filled the budget
// as far as they can: a record is charged whole when it is announced, so less
// than one record's room is left (size/2 is the looser bound of the time a
// record was charged as its buffer doubled, and still holds).
func waitFull(t *testing.T, b *inflight.Budget, size int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for b.InUse() <= b.Total()-size/2 {
		if time.Now().After(deadline) {
			t.Fatalf("the record budget holds %d of %d bytes: the stalled records were not charged", b.InUse(), b.Total())
		}
		time.Sleep(time.Millisecond)
	}
	if b.InUse() > b.Total() {
		t.Fatalf("the record budget holds %d of %d bytes", b.InUse(), b.Total())
	}
}

// waitInUse waits for the budget to hold exactly want bytes.
func waitInUse(t *testing.T, b *inflight.Budget, want int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for b.InUse() != want {
		if time.Now().After(deadline) {
			t.Fatalf("the record budget holds %d bytes, want %d", b.InUse(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// A record is charged the capacity of the buffer it ends in, and that buffer
// is no larger than the record: append's own growth rounds a megabyte up by a
// quarter, which was memory nothing counted.
func TestReadRecordChargesExactlyWhatItHolds(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}
	for _, size := range []int{smallBuffer + 4, 20000, 640000, 1<<20 + 200, maxRecordDefault} {
		ch := roomy()
		got, err := s.readRecord(oneFragment(make([]byte, size)), make([]byte, 0, smallBuffer), ch)
		if err != nil || len(got) != size {
			t.Fatalf("%d bytes: readRecord = %d bytes, %v", size, len(got), err)
		}
		if cap(got) != size {
			t.Errorf("%d bytes: the buffer has %d bytes of capacity", size, cap(got))
		}
		if ch.n != int64(cap(got)) || ch.b.InUse() != ch.n {
			t.Errorf("%d bytes: charged %d (budget %d) for a buffer of %d", size, ch.n, ch.b.InUse(), cap(got))
		}
		ch.release()
		if ch.b.InUse() != 0 {
			t.Errorf("%d bytes: %d bytes still charged after the release", size, ch.b.InUse())
		}
	}

	// A record that fits the connection's own buffer costs nothing.
	ch := roomy()
	if _, err := s.readRecord(oneFragment(make([]byte, smallBuffer)), make([]byte, 0, smallBuffer), ch); err != nil {
		t.Fatal(err)
	}
	if ch.n != 0 {
		t.Errorf("a record of %d bytes in the connection's buffer was charged %d", smallBuffer, ch.n)
	}
}

// A charge that already covers a size is asked for nothing more, and never
// gives back by growing: the budget moves by what is missing only.
func TestAChargeGrowsByWhatIsMissing(t *testing.T) {
	ch := roomy()
	for _, step := range []struct{ total, want int64 }{{100, 100}, {60, 100}, {100, 100}, {130, 130}} {
		if err := ch.grow(int(step.total)); err != nil {
			t.Fatal(err)
		}
		if ch.n != step.want || ch.b.InUse() != step.want {
			t.Fatalf("after grow(%d): charged %d, budget %d, want %d", step.total, ch.n, ch.b.InUse(), step.want)
		}
	}
	ch.release()
	ch.release() // a second release credits nothing
	if ch.b.InUse() != 0 {
		t.Fatalf("%d bytes still charged after the release", ch.b.InUse())
	}
}

// A connection that reaches a server already closed, before any other made
// the budget, must not wait for room on a context nobody will ever end.
func TestTheRecordBudgetOfAClosedServerDoesNotWait(t *testing.T) {
	s := &Server{}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	b, ctx := s.recordBudget()
	if b == nil || ctx.Err() == nil {
		t.Fatalf("budget %v, context error %v: a wait on it would outlive the server", b, ctx.Err())
	}
}

// A buffer with room left is filled before a larger one is made: a fragment
// that does not fit what is held costs no buffer smaller than that.
func TestReadRecordFillsTheRoomItHolds(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}
	ch := roomy()
	payload := bytes.Repeat([]byte{0xa5}, 3*smallBuffer)
	r := &countingReader{r: oneFragment(payload)}
	got, err := s.readRecord(r, make([]byte, 0, smallBuffer), ch)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("readRecord = %d bytes, %v", len(got), err)
	}
	// The mark, then the room held (smallBuffer), then two exact growths.
	if want := []int{4, smallBuffer, smallBuffer, smallBuffer}; !slicesEqual(r.sizes, want) {
		t.Fatalf("reads of %v bytes, want %v", r.sizes, want)
	}
	if cap(got) != len(payload) || ch.n != int64(len(payload)) {
		t.Fatalf("a buffer of %d bytes charged %d, want %d and %d", cap(got), ch.n, len(payload), len(payload))
	}
}

// countingReader records the size of each buffer it is asked to fill.
type countingReader struct {
	r     io.Reader
	sizes []int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.sizes = append(c.sizes, len(p))
	return c.r.Read(p)
}

func slicesEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A record that cannot fit the budget at all is refused, having been charged
// no more than the budget on the way.
func TestReadRecordRefusesARecordOverTheBudget(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}
	// The deadline is the record's: a refusal that waited for it instead of
	// answering at once is a connection held for RecordTimeout by one mark.
	start := time.Now()
	ch := &charge{b: inflight.NewBudget(64 << 10), ctx: context.Background(), deadline: start.Add(2 * time.Second)}
	got, err := s.readRecord(oneFragment(make([]byte, 100000)), nil, ch)
	if !errors.Is(err, errRecordBudget) || !errors.Is(err, inflight.ErrExceedsBudget) {
		t.Fatalf("readRecord = %v, want errRecordBudget wrapping ErrExceedsBudget", err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("the refusal took %v: it waited for room that cannot come", waited)
	}
	if cap(got) > 64<<10 || ch.n > 64<<10 {
		t.Fatalf("the refused record holds %d bytes, charged %d, on a budget of %d", cap(got), ch.n, 64<<10)
	}
	if ch.n != int64(cap(got)) {
		t.Fatalf("the refused record holds %d bytes and is charged %d", cap(got), ch.n)
	}
}

// A lent buffer the budget has no room for is left alone, and the record is
// read into a buffer of its own size all the same: whatever the pool holds,
// the charge is the capacity of the buffer the record ends in.
func TestReadRecordLeavesALentBufferItHasNoRoomFor(t *testing.T) {
	const lent = 21000
	s := &Server{}
	for range 50 { // sync.Pool drops puts at random under -race
		emptyLentBuffers()
		giveBack(make([]byte, 0, lent))
		// The deadline bounds the wait of a lent buffer taken for a charge
		// larger than the whole budget: that wait is for itself.
		start := time.Now()
		ch := &charge{b: inflight.NewBudget(lent - 1), ctx: context.Background(), deadline: start.Add(2 * time.Second)}
		got, err := s.readRecord(oneFragment(make([]byte, 20000)), nil, ch)
		if err != nil || cap(got) != 20000 || ch.n != 20000 {
			t.Fatalf("readRecord = %v, a buffer of %d bytes charged %d; want 20000 and 20000", err, cap(got), ch.n)
		}
		if waited := time.Since(start); waited > time.Second {
			t.Fatalf("the record took %v: it waited for room that cannot come", waited)
		}
	}
}

// With no room, a record waits -- it does not read on -- until its deadline,
// then fails; and it goes on as soon as another call credits the budget.
func TestARecordWaitsForRoomUntilItsDeadline(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}
	b := inflight.NewBudget(100 << 10)
	if !b.TryAcquire(80 << 10) {
		t.Fatal("an empty budget refused 80 KiB")
	}

	const wait = 150 * time.Millisecond
	ch := &charge{b: b, ctx: context.Background(), deadline: time.Now().Add(wait)}
	start := time.Now()
	_, err := s.readRecord(oneFragment(make([]byte, 60000)), nil, ch)
	if !errors.Is(err, errRecordBudget) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("readRecord = %v, want errRecordBudget wrapping the deadline", err)
	}
	if d := time.Since(start); d < wait-20*time.Millisecond {
		t.Fatalf("the record failed after %v, before its deadline of %v", d, wait)
	}
	if b.InUse() > 100<<10 {
		t.Fatalf("the budget holds %d of %d bytes", b.InUse(), 100<<10)
	}
	ch.release()
	waitInUse(t, b, 80<<10)

	// The same record, and room made while it waits.
	ch = &charge{b: b, ctx: context.Background(), deadline: time.Now().Add(30 * time.Second)}
	done := make(chan error, 1)
	go func() {
		got, err := s.readRecord(oneFragment(make([]byte, 60000)), nil, ch)
		if err == nil && len(got) != 60000 {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the record did not wait for room: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	b.Release(80 << 10)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the record failed once there was room: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the record never went on after the budget was credited")
	}
	if b.InUse() != 60000 {
		t.Fatalf("the budget holds %d bytes for a record of 60000", b.InUse())
	}

	// And the server's end wakes a record that has no deadline.
	ctx, cancel := context.WithCancel(context.Background())
	ch2 := &charge{b: b, ctx: ctx}
	go func() {
		_, err := s.readRecord(oneFragment(make([]byte, 60000)), nil, ch2)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, errRecordBudget) || !errors.Is(err, context.Canceled) {
			t.Fatalf("readRecord = %v, want errRecordBudget wrapping the cancellation", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a waiting record outlived the server's context")
	}
}

// stall opens a connection and sends all but the last byte of rec, a framed
// record (shared, so that the test's own copies do not weigh on the heap it
// measures).
func stall(t *testing.T, addr string, rec []byte) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = c.Write(rec[:len(rec)-1]) }() // may block: the server stops reading
	return c
}

// The bomb, at the scale of a unit test: more stalled records than the budget
// has room for. What they hold stays within the budget -- by the budget's own
// count AND by the heap's -- other calls are served meanwhile, every stalled
// connection is dropped at its RecordTimeout, and the budget ends empty.
func TestStalledRecordsHoldNoMoreThanTheBudget(t *testing.T) {
	const (
		budget = 2 << 20
		conns  = 24
		size   = 1 << 20 // 24 MiB asked for in all
	)
	s, addr := limitServer(t, func(s *Server) {
		s.MaxRecordBytes = budget
		s.RecordTimeout = 2 * time.Second
	})
	rec := oneFragment(make([]byte, size)).Bytes()
	held := make([]net.Conn, conns)
	emptyLentBuffers()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)

	for i := range held {
		held[i] = stall(t, addr, rec)
		defer held[i].Close()
	}
	b, _ := s.recordBudget()
	if b.Total() != budget {
		t.Fatalf("the budget is %d bytes, want MaxRecordBytes = %d", b.Total(), budget)
	}
	waitFull(t, b, size)
	time.Sleep(100 * time.Millisecond) // every record is at its wait, or stalled
	runtime.GC()
	runtime.ReadMemStats(&m1)
	grew := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
	t.Logf("%d stalled records of %d bytes on a budget of %d: live heap grew by %d KiB", conns, size, budget, grew>>10)
	if grew > 2*budget {
		t.Fatalf("live heap grew by %d bytes with a record budget of %d", grew, budget)
	}

	// A call that needs no room is served while the budget is full.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if rs, code, _ := replyOf(t, callOn(t, c, 1, 1)); rs != msgAccepted || code != uint32(StatusSuccess) {
		t.Fatalf("a small call under a full budget: reply_stat %d accept_stat %d", rs, code)
	}

	for i, h := range held {
		if !waitClosed(t, h, 10*time.Second) {
			t.Fatalf("stalled connection %d outlived its RecordTimeout", i)
		}
	}
	waitInUse(t, b, 0)
}

// The budget is charged while a call runs and credited when it has run:
// answered, or panicked.
func TestTheRecordBudgetIsCreditedWhenACallHasRun(t *testing.T) {
	emptyLentBuffers()
	g := newGate()
	s := &Server{}
	addr := rangedServer(t, s, map[uint32]Proc{
		1: func(c *Call) Status { g.started <- 1; <-g.release; return StatusSuccess },
		2: func(c *Call) Status { g.started <- 2; <-g.release; panic("boom") },
	}, nil)
	b, _ := s.recordBudget()
	args := make([]byte, 64<<10)
	for _, proc := range []uint32{1, 2} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		msg := callMsg(7, 2, testProg, testVers, proc, AuthNull, nil, args)
		if _, err := c.Write(oneFragment(msg).Bytes()); err != nil {
			t.Fatal(err)
		}
		waitStart(t, g)
		if got := b.InUse(); got != int64(len(msg)) {
			t.Errorf("procedure %d: %d bytes charged while a record of %d runs", proc, got, len(msg))
		}
		g.release <- struct{}{}
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			t.Fatalf("procedure %d: no reply: %v", proc, err)
		}
		waitInUse(t, b, 0)
		c.Close()
	}
}

// Close wakes the records that wait for room: without that, their connections'
// goroutines -- which Close waits for -- would sit until RecordTimeout.
func TestCloseWakesARecordWaitingForRoom(t *testing.T) {
	const budget = 1 << 20
	s := &Server{MaxRecordBytes: budget, RecordTimeout: time.Minute, IdleTimeout: -1}
	s.Register(&Program{Prog: testProg, Vers: testVers, Procs: map[uint32]Proc{}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve(ln) }()
	emptyLentBuffers()
	rec := oneFragment(make([]byte, 1<<20)).Bytes()
	for range 4 {
		defer stall(t, ln.Addr().String(), rec).Close()
	}
	b, _ := s.recordBudget()
	waitFull(t, b, 1<<20)
	time.Sleep(100 * time.Millisecond) // let every record reach its wait

	closed := make(chan struct{})
	go func() { s.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close waited on a record that waits for room")
	}
	<-served
	waitInUse(t, b, 0)
}

// A panic between the record and its procedure -- in the Authenticator here,
// on the connection's own goroutine -- costs the connection and nothing more:
// what the record held is credited. It was not: serveConn recovered, returned,
// and the charge was lost for the life of the server, so that some eighty such
// records of 2 MiB left no room for any large call again. So was the call's
// token: after MaxInFlightTotal such panics no connection was read at all, and
// Close waited for ever on connections that waited for a token.
func TestAPanicBeforeTheProcedureCreditsTheBudget(t *testing.T) {
	emptyLentBuffers()
	s := &Server{Auth: panicAuth{}, MaxInFlightTotal: 2, ErrorLog: log.New(io.Discard, "", 0)}
	s.Register(&Program{Prog: testProg, Vers: testVers, Procs: map[uint32]Proc{1: func(*Call) Status { return StatusSuccess }}})
	// The server is this test's own, with no Cleanup that closes it: a Close
	// that never returns is what a lost token costs, and it must fail the
	// test below, not hang the suite.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	addr := ln.Addr().String()
	b, _ := s.recordBudget()
	defer func() {
		closed := make(chan struct{})
		go func() { s.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(10 * time.Second):
			t.Error("Close never returned after panics outside a procedure")
		}
	}()
	for range 5 { // more than there are tokens
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		msg := callMsg(7, 2, testProg, testVers, 1, 6, nil, make([]byte, 64<<10))
		if _, err := c.Write(oneFragment(msg).Bytes()); err != nil {
			t.Fatal(err)
		}
		if !waitClosed(t, c, 10*time.Second) {
			t.Fatal("the connection outlived the panic of its Authenticator")
		}
		c.Close()
	}
	waitInUse(t, b, 0)
}

// A large record that is not a call drops its connection, and is credited.
func TestARecordThatIsNotACallCreditsTheBudget(t *testing.T) {
	emptyLentBuffers()
	s, addr := limitServer(t, nil)
	b, _ := s.recordBudget()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := make([]byte, 64<<10)
	binary.BigEndian.PutUint32(msg[0:], 7) // xid
	binary.BigEndian.PutUint32(msg[4:], 1) // REPLY: not a call
	if _, err := c.Write(oneFragment(msg).Bytes()); err != nil {
		t.Fatal(err)
	}
	if !waitClosed(t, c, 10*time.Second) {
		t.Fatal("the connection outlived a record that is not a call")
	}
	waitInUse(t, b, 0)
}

// A large record answered without a procedure -- a program nobody registered
// -- is credited when it is answered, not when its connection ends: the
// connection stays, idle, and holds nothing.
func TestARecordAnsweredWithoutAProcedureCreditsTheBudget(t *testing.T) {
	emptyLentBuffers()
	s, addr := limitServer(t, nil)
	b, _ := s.recordBudget()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	msg := callMsg(7, 2, testProg+1, testVers, 1, AuthNull, nil, make([]byte, 64<<10))
	if _, err := c.Write(oneFragment(msg).Bytes()); err != nil {
		t.Fatal(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("no reply to a call of an unknown program: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint32(hdr[:])&^lastFragment)
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	if rs, code, _ := replyOf(t, body); rs != msgAccepted || code == uint32(StatusSuccess) {
		t.Fatalf("reply_stat %d accept_stat %d, want an accepted refusal (PROG_UNAVAIL)", rs, code)
	}
	waitInUse(t, b, 0)
	// The connection is still there, and still served.
	if rs, code, _ := replyOf(t, callOn(t, c, 8, 1)); rs != msgAccepted || code != uint32(StatusSuccess) {
		t.Fatalf("the next call: reply_stat %d accept_stat %d", rs, code)
	}
}

// A charge that holds bytes and finds no room for more is refused at once: it
// does not wait while holding. The one that holds nothing waits (see
// TestARecordWaitsForRoomUntilItsDeadline).
func TestAChargeThatHoldsBytesDoesNotWaitForMore(t *testing.T) {
	b := inflight.NewBudget(100)
	ch := &charge{b: b, ctx: context.Background()} // no deadline: a wait is for ever
	if err := ch.grow(60); err != nil {
		t.Fatal(err)
	}
	if !b.TryAcquire(30) {
		t.Fatal("a budget of 100 holding 60 refused 30")
	}
	done := make(chan error, 1)
	go func() { done <- ch.grow(80) }()
	select {
	case err := <-done:
		if !errors.Is(err, errRecordBudget) || errors.Is(err, inflight.ErrExceedsBudget) {
			t.Fatalf("grow = %v, want errRecordBudget alone", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a charge holding 60 bytes waits for 20 more")
	}
	if ch.n != 60 || b.InUse() != 90 {
		t.Fatalf("after the refusal: charged %d, budget %d, want 60 and 90", ch.n, b.InUse())
	}
	// With room, the same growth is granted.
	b.Release(30)
	if err := ch.grow(80); err != nil || ch.n != 80 || b.InUse() != 80 {
		t.Fatalf("grow with room = %v, charged %d, budget %d", err, ch.n, b.InUse())
	}
	// More than the whole budget is refused as that, holding bytes or not:
	// the caller is told the record can never fit, not that it came too soon.
	if err := ch.grow(101); !errors.Is(err, errRecordBudget) || !errors.Is(err, inflight.ErrExceedsBudget) {
		t.Fatalf("grow past the whole budget = %v, want ErrExceedsBudget", err)
	}
	if ch.n != 80 || b.InUse() != 80 {
		t.Fatalf("after that refusal: charged %d, budget %d, want 80 and 80", ch.n, b.InUse())
	}
}

// A wait for room that ends at the record's deadline leaves the charge and the
// budget as they were: nothing is counted that was not granted, so the release
// that follows credits nothing it does not hold.
func TestAWaitThatFailsChargesNothing(t *testing.T) {
	b := inflight.NewBudget(100)
	if !b.TryAcquire(90) {
		t.Fatal("an empty budget of 100 refused 90")
	}
	ch := &charge{b: b, ctx: context.Background(), deadline: time.Now().Add(50 * time.Millisecond)}
	err := ch.grow(20)
	if !errors.Is(err, errRecordBudget) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("grow = %v, want errRecordBudget at the deadline", err)
	}
	if ch.n != 0 || b.InUse() != 90 {
		t.Fatalf("after the failed wait: charged %d, budget %d, want 0 and 90", ch.n, b.InUse())
	}
	ch.release()
	if b.InUse() != 90 {
		t.Fatalf("the release of an empty charge left %d bytes, want 90", b.InUse())
	}
}

// fragments frames each payload as a fragment of one record, the last one
// marked.
func fragments(payloads ...[]byte) *bytes.Buffer {
	var rec bytes.Buffer
	for i, p := range payloads {
		h := uint32(len(p))
		if i == len(payloads)-1 {
			h |= lastFragment
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], h)
		rec.Write(hdr[:])
		rec.Write(p)
	}
	return &rec
}

// A fragment is charged in full when it is announced, before a byte of it is
// read; and a later fragment that finds no room is refused there and then,
// the record holding what its first fragments were charged and no more.
func TestAFragmentIsChargedWhenItIsAnnounced(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}

	// The mark alone, and not one byte after it.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], lastFragment|50000)
	ch := roomy()
	if _, err := s.readRecord(bytes.NewReader(hdr[:]), nil, ch); !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		t.Fatalf("readRecord of a mark alone = %v", err)
	}
	if ch.n != 50000 {
		t.Fatalf("a fragment of 50000 bytes announced, %d charged", ch.n)
	}

	// Two fragments, with room for both: charged the sum, held exactly.
	ch = roomy()
	got, err := s.readRecord(fragments(make([]byte, 30000), make([]byte, 30000)), nil, ch)
	if err != nil || len(got) != 60000 || ch.n != 60000 {
		t.Fatalf("readRecord = %d bytes, %v, charged %d; want 60000 and 60000", len(got), err, ch.n)
	}

	// Room for the first only: the second is refused at once.
	b := inflight.NewBudget(50000)
	ch = &charge{b: b, ctx: context.Background()} // no deadline: a wait is for ever
	done := make(chan error, 1)
	go func() {
		_, err := s.readRecord(fragments(make([]byte, 30000), make([]byte, 30000)), nil, ch)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errRecordBudget) {
			t.Fatalf("readRecord = %v, want errRecordBudget", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a record holding its first fragment waits for room for the second")
	}
	if ch.n != 30000 || b.InUse() != 30000 {
		t.Fatalf("the refused record is charged %d (budget %d), want 30000", ch.n, b.InUse())
	}
}

// Records that each fit the budget are all served, in turn, when they do not
// fit together. They were not: each was charged as its buffer grew, so four
// records of 500 KiB on a budget of 1 MiB each held a part and waited for the
// rest -- for one another -- and all four were dropped at their deadline.
func TestRecordsThatFitInTurnAreAllServed(t *testing.T) {
	emptyLentBuffers()
	s := &Server{MaxRecordBytes: 1 << 20, RecordTimeout: 5 * time.Second}
	addr := rangedServer(t, s, map[uint32]Proc{1: func(*Call) Status { return StatusSuccess }}, nil)
	b, _ := s.recordBudget()
	msg := callMsg(7, 2, testProg, testVers, 1, AuthNull, nil, make([]byte, 500<<10))
	rec := oneFragment(msg).Bytes()
	conns := make([]net.Conn, 4)
	for i := range conns {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
		if _, err := c.Write(rec[:200<<10]); err != nil {
			t.Fatal(err)
		}
	}
	// Two are charged, whole; the other two wait, holding nothing.
	waitInUse(t, b, 2*int64(len(msg)))
	for _, c := range conns {
		go func() { _, _ = c.Write(rec[200<<10:]) }()
	}
	for i, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			t.Errorf("record %d of %d, which fits the budget alone, was not served: %v", i+1, len(conns), err)
		}
	}
	waitInUse(t, b, 0)
}

// The ceiling is compared by subtraction: on a 32-bit platform the sum of what
// is held and an announced 2 GiB wraps, and passed as a negative size.
func TestRecordTooLargeByItsSecondFragment(t *testing.T) {
	s := &Server{}
	var rec bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 16)
	rec.Write(hdr[:])
	rec.Write(make([]byte, 16))
	binary.BigEndian.PutUint32(hdr[:], lastFragment|0x7fffffff)
	rec.Write(hdr[:])
	ch := roomy()
	if _, err := s.readRecord(&rec, nil, ch); !errors.Is(err, errRecordTooLarge) {
		t.Fatalf("readRecord = %v, want errRecordTooLarge", err)
	}
	if ch.n != readChunk { // the buffer of the 16 bytes before it
		t.Fatalf("a refused fragment of 2 GiB: %d bytes charged, want %d", ch.n, readChunk)
	}

	// And the ceiling itself is reachable, to the byte, across fragments.
	s = &Server{MaxRecord: 64}
	if got, err := s.readRecord(fragments(make([]byte, 32), make([]byte, 32)), nil, roomy()); err != nil || len(got) != 64 || cap(got) != 64 {
		t.Fatalf("a record of MaxRecord bytes: %d bytes in a buffer of %d, %v", len(got), cap(got), err)
	}
	if _, err := s.readRecord(fragments(make([]byte, 32), make([]byte, 33)), nil, roomy()); !errors.Is(err, errRecordTooLarge) {
		t.Fatalf("a record of MaxRecord+1 bytes: %v, want errRecordTooLarge", err)
	}
}

// byteFragments frames size bytes as a record of fragments of one byte each.
func byteFragments(size int, last bool) []byte {
	rec := make([]byte, 0, 5*size)
	for i := range size {
		h := byte(0)
		if last && i == size-1 {
			h = 0x80
		}
		rec = append(rec, h, 0, 0, 1, byte(i))
	}
	return rec
}

// The bomb of small fragments: what a record costs to reassemble does not
// follow the size of its fragments. Growing the buffer by the fragment's size
// copied all of it at every fragment: 256 KiB sent a byte at a time cost
// 35 GB of allocation and five seconds of a core, for 1.3 MiB on the wire.
// RFC 5531 section 11 allows such a record, so it is read -- at the cost of
// any other.
func TestARecordOfTinyFragmentsCostsNoMoreThanItsSize(t *testing.T) {
	emptyLentBuffers()
	s := &Server{}
	for _, size := range []int{256 << 10, maxRecordDefault} {
		rec := bytes.NewReader(byteFragments(size, true))
		ch := roomy()
		own := make([]byte, 0, smallBuffer)
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		got, err := s.readRecord(rec, own, ch)
		runtime.ReadMemStats(&m1)
		if err != nil || len(got) != size {
			t.Fatalf("%d bytes: readRecord = %d bytes, %v", size, len(got), err)
		}
		for i := 0; i < size; i += 4099 {
			if got[i] != byte(i) {
				t.Fatalf("%d bytes: byte %d is %#x", size, i, got[i])
			}
		}
		allocated, mallocs := m1.TotalAlloc-m0.TotalAlloc, m1.Mallocs-m0.Mallocs
		t.Logf("%d bytes in fragments of 1: %d bytes allocated in %d allocations, a buffer of %d", size, allocated, mallocs, cap(got))
		// Steps of a quarter: the buffers made add up to five times the last.
		if allocated > 8*uint64(size) || mallocs > 200 {
			t.Errorf("%d bytes in fragments of 1: %d bytes allocated in %d allocations", size, allocated, mallocs)
		}
		limit := min(size+size/4+readChunk, maxRecordDefault)
		if cap(got) > limit {
			t.Errorf("%d bytes: a buffer of %d, more than a quarter over", size, cap(got))
		}
		if ch.n != int64(cap(got)) {
			t.Errorf("%d bytes: a buffer of %d charged %d", size, cap(got), ch.n)
		}
	}

	// And a record the budget has no room to grow by such a step is refused
	// there: it is not grown fragment by fragment instead.
	b := inflight.NewBudget(20000)
	if !b.TryAcquire(10000) {
		t.Fatal("an empty budget refused 10000")
	}
	ch := &charge{b: b, ctx: context.Background()} // no deadline: a wait is for ever
	r := &countingReader{r: bytes.NewReader(byteFragments(20000, false))}
	done := make(chan error, 1)
	var got []byte
	go func() {
		var err error
		got, err = s.readRecord(r, nil, ch)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errRecordBudget) {
			t.Fatalf("readRecord = %v, want errRecordBudget", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a record of tiny fragments waits for room while it holds a buffer")
	}
	// 4096, then 8192; 12288 has no room. The charge is the buffer and the
	// one byte announced that it has no room for.
	if len(got) != 8192 || cap(got) != 8192 || ch.n != 8193 {
		t.Fatalf("refused holding %d bytes in a buffer of %d, charged %d; want 8192, 8192 and 8193", len(got), cap(got), ch.n)
	}
}

// A reply that fills less than a quarter of a lent buffer leaves it.
func TestAReplyDoesNotKeepALentBufferItBarelyFills(t *testing.T) {
	same := func(a, b []byte) bool { return &a[:1][0] == &b[:1][0] }

	// The connection's own buffer, whatever it holds.
	own := make([]byte, 4, smallBuffer)
	if got := fitted(own); !same(got, own) {
		t.Error("a reply in the connection's own buffer was copied")
	}
	// More than a quarter: kept, a megabyte is not copied.
	big := make([]byte, 2049+1, smallBuffer+4)
	if got := fitted(big); !same(got, big) {
		t.Error("a reply filling more than a quarter of its buffer was copied")
	}
	// A quarter or less: a buffer of its own size, the same bytes.
	for _, n := range []int{4, 2049} {
		lent := make([]byte, n, smallBuffer+4)
		for i := range lent {
			lent[i] = byte(i + 1)
		}
		got := fitted(lent)
		if same(got, lent) || cap(got) != n || !bytes.Equal(got, lent) {
			t.Errorf("a reply of %d bytes in a buffer of %d: fitted gave %d bytes in a buffer of %d", n, cap(lent), len(got), cap(got))
		}
	}
	// And the buffer it leaves is lent again.
	found := false
	for range 50 { // sync.Pool drops puts at random under -race
		emptyLentBuffers()
		fitted(make([]byte, 4, 1<<20))
		if b := borrow(1 << 20); b != nil {
			found = true
			break
		}
	}
	if !found {
		t.Error("the buffer a small reply left was not given back")
	}
}

// capListener hands out connections that note the capacity of the largest
// buffer written to them.
type capListener struct {
	net.Listener
	largest *atomic.Int64
}

func (l capListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return capConn{c, l.largest}, nil
}

type capConn struct {
	net.Conn
	largest *atomic.Int64
}

func (c capConn) Write(p []byte) (int, error) {
	for {
		was := c.largest.Load()
		if int64(cap(p)) <= was || c.largest.CompareAndSwap(was, int64(cap(p))) {
			break
		}
	}
	return c.Conn.Write(p)
}

// On the wire: with a record's 2 MiB buffer in the pool, the reply of four
// bytes -- of a procedure, or of a refusal -- is not written from it. It was,
// and stayed there, charged to nothing, for as long as the client did not
// read: 2 MiB for each of the server's call tokens.
func TestASmallReplyIsNotWrittenFromALargeLentBuffer(t *testing.T) {
	var largest atomic.Int64
	s := &Server{}
	s.Register(&Program{Prog: testProg, Vers: testVers, Procs: map[uint32]Proc{
		1: func(c *Call) Status { c.Res.Uint32(42); return StatusSuccess },
	}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(capListener{ln, &largest}) }()
	defer func() { s.Close(); <-done }()

	for _, prog := range []uint32{testProg, testProg + 1} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		for xid := range uint32(50) { // sync.Pool drops puts at random under -race
			emptyLentBuffers()
			for range 4 {
				giveBack(make([]byte, 0, maxRecordDefault))
			}
			msg := callMsg(xid, 2, prog, testVers, 1, AuthNull, nil, nil)
			if _, err := c.Write(oneFragment(msg).Bytes()); err != nil {
				t.Fatal(err)
			}
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, make([]byte, binary.BigEndian.Uint32(hdr[:])&^lastFragment)); err != nil {
				t.Fatal(err)
			}
		}
		c.Close()
		if got := largest.Load(); got > smallBuffer {
			t.Errorf("program %d: a reply was written from a buffer of %d bytes", prog, got)
		}
	}
}
