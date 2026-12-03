package chaos

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

const blockSize = 4096

// workload drives writers (each owning a disjoint block range) and readers
// against one file through addr, judging every read with the oracle.
type workload struct {
	tr          *blockoracle.Tracker
	fh          nfsclient.FH
	addr        string
	writers     int
	readers     int
	blocksEach  int
	opsEach     int
	useUnstable bool
	allUnstable bool // with useUnstable: never FILE_SYNC
	commitEvery int  // UNSTABLE writes per COMMIT (0 = 1)
	shared      bool // every writer uses the same block range
	seed        uint64
	// dial, when set, gives worker n (writers 1.., readers 1000..) its own
	// address, so a fault proxy keys each worker's decisions by a stable id.
	dial func(worker int) string

	mu         sync.Mutex
	counts     map[blockoracle.Kind]int
	violations map[string][]string // per invariant
	okWrites   int
	failWrites int
	resent     int // writes sent again after a failed or changed-verifier COMMIT
	reads      int
}

// span is the number of blocks the workload touches.
func (w *workload) span() int {
	if w.shared {
		return w.blocksEach
	}
	return w.writers * w.blocksEach
}

func (w *workload) violate(v blockoracle.Violation, format string, a ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.counts[v.Kind]++
	id := invariant(v.Kind)
	if len(w.violations[id]) < 5 {
		w.violations[id] = append(w.violations[id], fmt.Sprintf(format, a...)+": "+v.String())
	}
}

// invariant maps an oracle verdict to the invariant it breaks.
func invariant(k blockoracle.Kind) string {
	switch k {
	case blockoracle.KindLost:
		return "I1"
	case blockoracle.KindTorn:
		return "I3"
	case blockoracle.KindStale:
		return "I6"
	default:
		return "I4"
	}
}

// verdicts reports each of I1, I3, I4, I6 through check, once per test.
func (w *workload) verdicts(t *testing.T, prefix string) {
	t.Helper()
	w.verdictsOf(t, prefix, "I1", "I3", "I4", "I6")
}

// verdictsOf is verdicts for the listed invariants only.
func (w *workload) verdictsOf(t *testing.T, prefix string, ids ...string) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, id := range ids {
		n := 0
		for k, c := range w.counts {
			if invariant(k) == id {
				n += c
			}
		}
		check(t, prefix+id, n > 0, fmt.Sprintf("%d violations; first: %v", n, w.violations[id]))
	}
}

// send writes wr and records what the server said: no reply at all (a transport
// error) is Fail, an error status or a short count is Reject, and only a full
// count returns ok.
func (w *workload) send(cl *nfsclient.Client, wr *blockoracle.Write, mode uint32) (nfsclient.WriteResult, bool) {
	res, err := cl.Write(w.fh, wr.Offset(), mode, wr.Data())
	switch {
	case err != nil:
		wr.Fail()
	case res.Status != 0 || int(res.Count) != len(wr.Data()):
		wr.Reject()
	default:
		return res, true
	}
	w.mu.Lock()
	w.failWrites++
	w.mu.Unlock()
	return res, false
}

// addrOf is the address worker n connects to.
func (w *workload) addrOf(worker int) string {
	if w.dial != nil {
		return w.dial(worker)
	}
	return w.addr
}

func (w *workload) writer(id int) {
	cl := nfsclient.New(w.addrOf(id + 1))
	defer cl.Close()
	rng := rand.New(rand.NewPCG(w.seed, uint64(id)))
	base := id * w.blocksEach
	if w.shared {
		base = 0
	}
	every := max(1, w.commitEvery)
	var weak []*blockoracle.Write
	var weakVerf [][8]byte
	// flush COMMITs the UNSTABLE writes sent so far. A client that does not get a
	// successful COMMIT with the verifier its WRITEs carried must send the data
	// again (RFC 1813 §3.3.7): the write is new again and its loss is a failure.
	flush := func() {
		if len(weak) == 0 {
			return
		}
		st, verf, err := cl.Commit(w.fh)
		for i, x := range weak {
			if err == nil && st == 0 && verf == weakVerf[i] {
				x.Committed()
				w.mu.Lock()
				w.okWrites++
				w.mu.Unlock()
				continue
			}
			w.mu.Lock()
			w.resent++
			w.mu.Unlock()
			x.Resend()
			if _, ok := w.send(cl, x, nfsclient.FileSync); ok {
				x.Ack()
				w.mu.Lock()
				w.okWrites++
				w.mu.Unlock()
			}
		}
		weak, weakVerf = nil, nil
	}
	for range w.opsEach {
		n := 1 + rng.IntN(min(4, w.blocksEach))
		first := base + rng.IntN(w.blocksEach-n+1)
		wr := w.tr.Begin(uint32(id+1), first, n)
		mode := uint32(nfsclient.FileSync)
		if w.useUnstable && (w.allUnstable || rng.IntN(2) == 0) {
			mode = nfsclient.Unstable
		}
		res, ok := w.send(cl, wr, mode)
		if !ok {
			continue
		}
		if res.Committed == nfsclient.Unstable {
			wr.AckUnstable()
			weak = append(weak, wr)
			weakVerf = append(weakVerf, res.Verf)
			if len(weak) >= every {
				flush()
			}
			continue
		}
		wr.Ack()
		w.mu.Lock()
		w.okWrites++
		w.mu.Unlock()
	}
	flush()
}

func (w *workload) reader(id int, stop <-chan struct{}) {
	cl := nfsclient.New(w.addrOf(1000 + id))
	defer cl.Close()
	rng := rand.New(rand.NewPCG(w.seed, uint64(1000+id)))
	total := w.span()
	for {
		select {
		case <-stop:
			return
		default:
		}
		n := 1 + rng.IntN(8)
		first := rng.IntN(max(1, total-n+1))
		start := w.tr.Tick()
		data, _, err := cl.Read(w.fh, uint64(first*blockSize), uint32(n*blockSize))
		if err != nil {
			continue
		}
		data = data[:len(data)/blockSize*blockSize]
		for _, v := range w.tr.CheckRead(start, first, data) {
			w.violate(v, "read of blocks %d..%d", first, first+n-1)
		}
		if got := len(data) / blockSize; got < n {
			for _, v := range w.tr.CheckMissing(start, first+got, n-got) {
				w.violate(v, "short read at blocks %d..%d", first, first+n-1)
			}
		}
		w.mu.Lock()
		w.reads++
		w.mu.Unlock()
	}
}

// run executes the workload and then verifies the whole file through verifyAddr
// (normally the server directly, with no proxy in the way).
func (w *workload) run(t *testing.T, verifyAddr string) {
	t.Helper()
	w.counts = map[blockoracle.Kind]int{}
	w.violations = map[string][]string{}
	var wg, rg sync.WaitGroup
	stop := make(chan struct{})
	for i := range w.readers {
		rg.Add(1)
		go func() { defer rg.Done(); w.reader(i, stop) }()
	}
	for i := range w.writers {
		wg.Add(1)
		go func() { defer wg.Done(); w.writer(i) }()
	}
	wg.Wait()
	close(stop)
	rg.Wait()

	cl := nfsclient.New(verifyAddr)
	defer cl.Close()
	total := w.span()
	start := w.tr.Tick()
	attr, err := cl.Getattr(w.fh)
	if err != nil {
		t.Fatalf("final getattr: %v", err)
	}
	// The size is judged against the writes (an acknowledged write must be inside
	// it, nothing may lie past the last byte any write targeted), and the file is
	// read to ITS size, not to the span: bytes where nobody wrote are zeroes or
	// a violation.
	for _, v := range w.tr.CheckSize(start, attr.Size) {
		w.violate(v, "final")
	}
	data, err := cl.ReadAll(w.fh, attr.Size, 32*1024)
	if err != nil {
		t.Fatalf("final read: %v", err)
	}
	if len(data)%blockSize != 0 {
		w.violate(blockoracle.Violation{Kind: blockoracle.KindUnexpected, Block: len(data) / blockSize,
			Detail: fmt.Sprintf("file ends mid-block at %d", len(data))}, "final")
	}
	got := len(data) / blockSize
	for _, v := range w.tr.CheckRead(start, 0, data[:got*blockSize]) {
		w.violate(v, "final")
	}
	for _, v := range w.tr.CheckMissing(start, got, total-got) {
		w.violate(v, "final (file size %d)", attr.Size)
	}
}
