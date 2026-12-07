package rpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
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
// as far as they can: the record at the head of the queue asks for at most
// size/2 more (a buffer doubles), so less than that is left.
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
