package chaos

import (
	"testing"
	"time"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/faultproxy"
)

func newWorkload(t *testing.T, e *env, addr string, seed uint64) *workload {
	t.Helper()
	cl, root := e.client(e.addr)
	fh, err := cl.Create(root, "data", false)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return &workload{
		tr:          blockoracle.NewTracker(1, blockSize),
		fh:          fh,
		addr:        addr,
		writers:     size(4, 16),
		readers:     size(2, 6),
		blocksEach:  8,
		opsEach:     size(40, 400),
		useUnstable: true,
		seed:        seed,
	}
}

// I1 (acknowledged writes survive), I3 (no torn block), I4 (no corruption or
// misplacement), I6 (no stale read) with the client talking to the server
// directly.
func TestIntegrityDirect(t *testing.T) {
	e := newEnv(t)
	w := newWorkload(t, e, e.addr, 1)
	w.run(t, e.addr)
	if w.okWrites == 0 || w.reads == 0 {
		t.Fatalf("workload did nothing: %d writes ok, %d reads", w.okWrites, w.reads)
	}
	w.verdicts(t, "direct/")
}

// The same through the fault proxy: delayed and reordered records, CALLs and
// REPLYs re-framed as fragments, connections reset. Each writer owns its
// blocks, so a retransmission can only repeat identical bytes.
func TestIntegrityProxy(t *testing.T) {
	e := newEnv(t)
	px, err := faultproxy.Start(e.addr, faultproxy.Config{
		Seed:     7,
		ToServer: faultproxy.Faults{Fragment: 0.4, Delay: 0.2, Reset: 0.01, MaxDelay: 3 * time.Millisecond},
		ToClient: faultproxy.Faults{Fragment: 0.4, Delay: 0.2, Reset: 0.01, MaxDelay: 3 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	w := newWorkload(t, e, px.Addr(), 7)
	w.run(t, e.addr)
	px.Quiesce()
	t.Log(px.Describe())
	if w.okWrites == 0 {
		t.Fatalf("no write succeeded through the proxy; %s", px.Describe())
	}
	if px.Counts()["fragment"] == 0 {
		t.Fatal("the proxy never fragmented a record")
	}
	w.verdicts(t, "proxy/")
}

// Overlapping writers: several writers hit the SAME blocks at once. Any of the
// concurrent writers' blocks is a legal outcome, a torn mix is not.
func TestIntegrityOverlap(t *testing.T) {
	e := newEnv(t)
	cl, root := e.client(e.addr)
	fh, err := cl.Create(root, "overlap", false)
	if err != nil {
		t.Fatal(err)
	}
	w := &workload{
		tr: blockoracle.NewTracker(2, blockSize), fh: fh, addr: e.addr, shared: true,
		writers: size(4, 12), readers: 2, blocksEach: 8, opsEach: size(30, 300), seed: 3,
	}
	w.run(t, e.addr)
	w.verdicts(t, "overlap/")
}
