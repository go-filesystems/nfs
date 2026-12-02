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
	shared      bool // every writer uses the same block range
	seed        uint64

	mu         sync.Mutex
	counts     map[blockoracle.Kind]int
	violations []string
	okWrites   int
	failWrites int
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
	if len(w.violations) < 20 {
		w.violations = append(w.violations, fmt.Sprintf(format, a...)+": "+v.String())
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
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, id := range []string{"I1", "I3", "I4", "I6"} {
		n := 0
		for k, c := range w.counts {
			if invariant(k) == id {
				n += c
			}
		}
		check(t, prefix+id, n > 0, fmt.Sprintf("%d violations; first: %v", n, w.violations))
	}
}

func (w *workload) writer(id int) {
	cl := nfsclient.New(w.addr)
	defer cl.Close()
	rng := rand.New(rand.NewPCG(w.seed, uint64(id)))
	base := id * w.blocksEach
	if w.shared {
		base = 0
	}
	for range w.opsEach {
		n := 1 + rng.IntN(min(4, w.blocksEach))
		first := base + rng.IntN(w.blocksEach-n+1)
		wr := w.tr.Begin(uint32(id+1), first, n)
		unstable := w.useUnstable && rng.IntN(2) == 0
		mode := uint32(nfsclient.FileSync)
		if unstable {
			mode = nfsclient.Unstable
		}
		res, err := cl.Write(w.fh, wr.Offset(), mode, wr.Data())
		if err != nil || res.Status != 0 || int(res.Count) != len(wr.Data()) {
			wr.Fail()
			w.mu.Lock()
			w.failWrites++
			w.mu.Unlock()
			continue
		}
		if res.Committed == nfsclient.Unstable {
			wr.AckUnstable()
			st, verf, err := cl.Commit(w.fh)
			if err != nil || st != 0 || verf != res.Verf {
				continue // not durable as far as we know
			}
			wr.Committed()
		} else {
			wr.Ack()
		}
		w.mu.Lock()
		w.okWrites++
		w.mu.Unlock()
	}
}

func (w *workload) reader(id int, stop <-chan struct{}) {
	cl := nfsclient.New(w.addr)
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
	data, err := cl.ReadAll(w.fh, min(attr.Size, uint64(total*blockSize)), 32*1024)
	if err != nil {
		t.Fatalf("final read: %v", err)
	}
	got := len(data) / blockSize
	for _, v := range w.tr.CheckRead(start, 0, data[:got*blockSize]) {
		w.violate(v, "final")
	}
	for _, v := range w.tr.CheckMissing(start, got, total-got) {
		w.violate(v, "final (file size %d)", attr.Size)
	}
}
