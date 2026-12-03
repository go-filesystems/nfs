package chaos

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/faultfs"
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

// The UNSTABLE, COMMIT and whole-file fallback paths: over a driver with no
// OpenFile and a volume Sync, WRITEs are answered UNSTABLE and batches of them
// are committed. Plain osfs answers FILE_SYNC to everything and never gets here.
func TestIntegritySyncedUnstableCommit(t *testing.T) {
	e := newSyncedEnv(t)
	w := newWorkload(t, e, e.addr, 21)
	w.commitEvery = 4
	w.run(t, e.addr)
	if w.okWrites == 0 || w.reads == 0 {
		t.Fatalf("workload did nothing: %d writes ok, %d reads", w.okWrites, w.reads)
	}
	w.verdicts(t, "synced/")
}

// A COMMIT whose Sync fails loses what it was to make durable (faultfs.Synced
// takes it back). The server must answer the COMMIT with an error so that the
// client sends the batch again; one that answers success has lost data, and the
// oracle sees it. One writer: a failed Sync is volume-wide, and the verifier
// that would tell a second writer about it is the known failure of #57.
func TestIntegritySyncedCommitSyncFailures(t *testing.T) {
	e := newSyncedEnv(t)
	w := newWorkload(t, e, e.addr, 23)
	w.writers, w.readers = 1, 1
	w.allUnstable = true
	w.commitEvery = 3
	w.opsEach = size(60, 600)
	w.blocksEach = 64 // wide, so that a lost batch is not hidden by a later overwrite
	e.ffs.Set(faultfs.EveryNth(faultfs.OpSync, 3, faultfs.ErrIO))
	w.run(t, e.addr)
	w.verdicts(t, "synced-commit/")
	if w.resent == 0 {
		t.Errorf("no batch was ever resent: the failing Sync never reached a COMMIT (fired %d)", e.ffs.Fired())
	}
}

// perWorker gives each worker its own proxy listener, so its fault decisions
// are keyed by the worker, not by the order the workers happened to connect.
func perWorker(t *testing.T, px *faultproxy.Proxy) func(int) string {
	return func(worker int) string {
		a, err := px.AddrFor(worker)
		if err != nil {
			t.Errorf("proxy listener for worker %d: %v", worker, err)
			return px.Addr()
		}
		return a
	}
}

// The same through the fault proxy: dropped (the client retransmits the same
// xid), delayed and reordered records, CALLs and REPLYs re-framed as
// fragments, connections reset. Each writer owns its blocks, so a
// retransmission can only repeat identical bytes. Duplicated records are in
// TestIntegrityProxyDuplicates.
func TestIntegrityProxy(t *testing.T) {
	e := newEnv(t)
	f := faultproxy.Faults{Fragment: 0.4, Delay: 0.2, Drop: 0.01, Reorder: 0.1, Reset: 0.01, MaxDelay: 3 * time.Millisecond}
	px, err := faultproxy.Start(e.addr, faultproxy.Config{Seed: 7, ToServer: f, ToClient: f})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	w := newWorkload(t, e, px.Addr(), 7)
	w.dial = perWorker(t, px)
	w.run(t, e.addr)
	px.Quiesce()
	t.Log(px.Describe())
	if w.okWrites == 0 {
		t.Fatalf("no write succeeded through the proxy; %s", px.Describe())
	}
	c := px.Counts()
	for _, k := range []string{"fragment", "delay", "reorder", "drop", "reset"} {
		if c[k] == 0 {
			t.Fatalf("the proxy never injected %q: %s", k, px.Describe())
		}
	}
	w.verdicts(t, "proxy/")
}

// Duplicated records reach the server end to end. A copy of an OLD write that
// lands after a newer write of the same block overwrites it: that is the
// missing duplicate request cache (go-filesystems/nfs#56) and shows as I6
// (stale), which is recorded as an observation, not asserted. A duplicate can
// never lose, tear or invent data, so I1, I3 and I4 stay strict.
func TestIntegrityProxyDuplicates(t *testing.T) {
	e := newEnv(t)
	f := faultproxy.Faults{Dup: 0.3, Fragment: 0.3, MaxDelay: 4 * time.Millisecond}
	px, err := faultproxy.Start(e.addr, faultproxy.Config{Seed: 11, ToServer: f, ToClient: f})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	w := newWorkload(t, e, px.Addr(), 11)
	w.dial = perWorker(t, px)
	w.run(t, e.addr)
	px.Quiesce()
	if px.Counts()["dup"] == 0 {
		t.Fatalf("the proxy never duplicated a record: %s", px.Describe())
	}
	w.verdictsOf(t, "proxy-dup/", "I1", "I3", "I4")
	w.mu.Lock()
	stale := w.counts[blockoracle.KindStale]
	w.mu.Unlock()
	record("proxy-dup/I6", fmt.Sprintf("OBSERVED go-filesystems/nfs#56: %d stale", stale))
	t.Logf("duplicates fired %d; stale blocks after a duplicate: %d (go-filesystems/nfs#56); %s",
		px.Counts()["dup"], stale, px.Describe())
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
