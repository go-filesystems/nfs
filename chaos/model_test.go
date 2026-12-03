package chaos

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// fileModel is the reference the server is compared with: a flat directory of
// byte slices. Everything the model says is plain POSIX semantics.
type fileModel struct {
	files map[string][]byte
}

func (m *fileModel) write(name string, off int, data []byte) {
	b := m.files[name]
	if need := off + len(data); need > len(b) {
		b = append(b, make([]byte, need-len(b))...)
	}
	copy(b[off:], data)
	m.files[name] = b
}

func (m *fileModel) truncate(name string, size int) {
	b := m.files[name]
	if size > len(b) {
		b = append(b, make([]byte, size-len(b))...)
	}
	m.files[name] = b[:size]
}

// opData is the bytes of operation n: deterministic, never all zero.
func opData(n, length int) []byte {
	b := make([]byte, length)
	for i := range b {
		b[i] = byte(1 + (n*31+i*7)%255)
	}
	return b
}

// sameAsModel reads name back from the server and compares it with the model.
func sameAsModel(cl *nfsclient.Client, root nfsclient.FH, m *fileModel, name string) error {
	fh, err := cl.Lookup(root, name)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", name, err)
	}
	at, err := cl.Getattr(fh)
	if err != nil {
		return fmt.Errorf("getattr %s: %w", name, err)
	}
	want := m.files[name]
	if at.Size != uint64(len(want)) {
		return fmt.Errorf("%s: size %d, model %d", name, at.Size, len(want))
	}
	got, err := cl.ReadAll(fh, at.Size, 1024)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s: content differs from the model (%d bytes)", name, len(want))
	}
	return nil
}

// M1: a random sequence of namespace and data operations, applied to the server
// and to the model, never makes them disagree (no fault injection: this is the
// functional baseline the chaos runs stand on).
func TestModelBased(t *testing.T) {
	for seed := uint64(1); seed <= uint64(size(3, 20)); seed++ {
		e := newEnv(t)
		cl, root := e.client(e.addr)
		m := &fileModel{files: map[string][]byte{}}
		rng := rand.New(rand.NewPCG(seed, 99))
		names := []string{"a", "b", "c", "d"}
		fhs := map[string]nfsclient.FH{}
		var failure string
		for n := 0; n < size(150, 2000) && failure == ""; n++ {
			name := names[rng.IntN(len(names))]
			_, present := m.files[name]
			var err error
			what := ""
			switch k := rng.IntN(10); {
			case !present:
				what = "create " + name
				var fh nfsclient.FH
				if fh, err = cl.Create(root, name, true); err == nil {
					fhs[name] = fh
					m.files[name] = []byte{}
				}
			case k < 5:
				off, ln := rng.IntN(3000), 1+rng.IntN(700)
				what = fmt.Sprintf("write %s off %d len %d", name, off, ln)
				d := opData(n, ln)
				var w nfsclient.WriteResult
				if w, err = cl.Write(fhs[name], uint64(off), 2, d); err == nil {
					if int(w.Count) != ln {
						failure = fmt.Sprintf("op %d %s: count %d", n, what, w.Count)
					}
					m.write(name, off, d)
				}
			case k < 7:
				sz := rng.IntN(4000)
				what = fmt.Sprintf("truncate %s to %d", name, sz)
				u := uint64(sz)
				if err = cl.Setattr(fhs[name], nfsclient.Sattr{Size: &u}); err == nil {
					m.truncate(name, sz)
				}
			case k == 7:
				what = "remove " + name
				if err = cl.Remove(root, name); err == nil {
					delete(m.files, name)
					delete(fhs, name)
				}
			default:
				to := names[rng.IntN(len(names))]
				what = fmt.Sprintf("rename %s -> %s", name, to)
				if err = cl.Rename(root, name, root, to); err == nil && to != name {
					m.files[to] = m.files[name]
					delete(m.files, name)
					delete(fhs, name)
					delete(fhs, to)
					if fhs[to], err = cl.Lookup(root, to); err != nil {
						failure = fmt.Sprintf("op %d %s: lookup of the target: %v", n, what, err)
					}
				}
			}
			if failure == "" && err != nil {
				failure = fmt.Sprintf("op %d %s: %v", n, what, err)
			}
			for _, nm := range names {
				if failure != "" {
					break
				}
				if _, ok := m.files[nm]; ok {
					if e := sameAsModel(cl, root, m, nm); e != nil {
						failure = fmt.Sprintf("after op %d (%s): %v", n, what, e)
					}
				} else if _, e := cl.Lookup(root, nm); e != nfsclient.Status(nfsclient.ErrNoEnt) {
					failure = fmt.Sprintf("after op %d (%s): %s is gone in the model but lookup says %v", n, what, nm, e)
				}
			}
		}
		check(t, "M1-model-agreement", failure != "", fmt.Sprintf("seed %d: %s", seed, failure))
		if failure != "" {
			return
		}
	}
}

// M2: the model across several connections, with UNSTABLE writes followed by
// COMMIT and files larger than any single WRITE or 4 KiB block: what one
// connection writes and commits, another reads, and it matches the model after
// every operation. One operation at a time, so the model is exact.
//
// It runs over osfs (every WRITE FILE_SYNC) and over faultfs.Synced, where
// UNSTABLE writes, COMMIT and the whole-file fallback are reached; there a power
// cut follows every COMMIT, which makes durable everything before it, so a
// COMMIT that does not sync loses data the model still holds.
func TestModelBasedAcrossConnections(t *testing.T) {
	for _, synced := range []bool{false, true} {
		name := "osfs"
		if synced {
			name = "synced"
		}
		t.Run(name, func(t *testing.T) { modelAcrossConnections(t, synced) })
	}
}

func modelAcrossConnections(t *testing.T, synced bool) {
	for seed := uint64(1); seed <= uint64(size(2, 10)); seed++ {
		e := newEnvMode(t, synced)
		const conns = 3
		cls := make([]*nfsclient.Client, conns)
		var root nfsclient.FH
		for i := range cls {
			cls[i], root = e.client(e.addr)
		}
		m := &fileModel{files: map[string][]byte{}}
		rng := rand.New(rand.NewPCG(seed, 7))
		fhs := map[string]nfsclient.FH{}
		names := []string{"x", "y"}
		var failure string
		for n := 0; n < size(120, 1500) && failure == ""; n++ {
			cl := cls[rng.IntN(conns)]
			name := names[rng.IntN(len(names))]
			what := ""
			var err error
			if _, ok := m.files[name]; !ok {
				what = "create " + name
				var fh nfsclient.FH
				if fh, err = cl.Create(root, name, true); err == nil {
					fhs[name], m.files[name] = fh, []byte{}
				}
			} else if k := rng.IntN(10); k < 6 {
				off, ln := rng.IntN(20000), 1+rng.IntN(6000)
				stable := uint32(2)
				if k < 3 {
					stable = nfsclient.Unstable
				}
				what = fmt.Sprintf("write %s off %d len %d stable %d", name, off, ln, stable)
				d := opData(n, ln)
				var w nfsclient.WriteResult
				if w, err = cl.Write(fhs[name], uint64(off), stable, d); err == nil {
					if int(w.Count) != ln {
						failure = fmt.Sprintf("op %d %s: count %d", n, what, w.Count)
					}
					m.write(name, off, d)
					if stable == nfsclient.Unstable {
						what += " + commit"
						var st uint32
						if st, _, err = cl.Commit(fhs[name]); err == nil && st != 0 {
							failure = fmt.Sprintf("op %d %s: commit status %d", n, what, st)
						}
						if err == nil && synced {
							e.syn.Lose() // a power cut right after the COMMIT
						}
					}
				}
			} else if k < 8 {
				sz := rng.IntN(22000)
				what = fmt.Sprintf("truncate %s to %d", name, sz)
				u := uint64(sz)
				if err = cl.Setattr(fhs[name], nfsclient.Sattr{Size: &u}); err == nil {
					m.truncate(name, sz)
				}
			} else {
				what = "remove " + name
				if err = cl.Remove(root, name); err == nil {
					delete(m.files, name)
					delete(fhs, name)
				}
			}
			if failure == "" && err != nil {
				failure = fmt.Sprintf("op %d %s: %v", n, what, err)
			}
			// Every connection must agree with the model, not only the writer.
			for ci := 0; ci < conns && failure == ""; ci++ {
				for _, nm := range names {
					if _, ok := m.files[nm]; ok {
						if e := sameAsModel(cls[ci], root, m, nm); e != nil {
							failure = fmt.Sprintf("after op %d (%s), read on connection %d: %v", n, what, ci, e)
							break
						}
					}
				}
			}
		}
		check(t, "M2-model-across-connections", failure != "", fmt.Sprintf("seed %d: %s", seed, failure))
		if failure != "" {
			return
		}
	}
}

// M3: concurrent overlapping writes, judged by acknowledgement order. Every
// WRITE fills a run of 512-byte blocks with one unique 8-byte id, and every
// write is stamped with a logical clock when it is sent and when it is
// acknowledged. After all connections are done each block must hold ONE write's
// id (no tearing), a write that touched that block, and not a write that was
// acknowledged BEFORE another write to the same block was sent: that later write
// overwrote it, so seeing it is a lost update or a reordering. The blocks are
// judged twice: once right after the concurrent phase (this is the only judgment
// of what the concurrent writers left: tearing, an id nobody wrote, a reordered
// overlap), and once after a quiet sweep (one connection writes each block, then
// another does, twice) that overwrites every block, so the last writer of each is
// known exactly, as in blockoracle's `superseded`. The second judgment checks the
// sweep, not the concurrent phase. In the synced mode some writes are UNSTABLE,
// writers COMMIT, and a power cut follows the last COMMIT: a COMMIT that did not
// sync loses the sweep.
func TestConcurrentOverlappingWritesAreLinearizablePerBlock(t *testing.T) {
	for _, synced := range []bool{false, true} {
		name := "osfs"
		if synced {
			name = "synced"
		}
		t.Run(name, func(t *testing.T) { concurrentOverlap(t, synced) })
	}
}

func concurrentOverlap(t *testing.T, synced bool) {
	e := newEnvMode(t, synced)
	const blk, blocks, writers = 512, 12, 4
	type wrec struct{ id, send, ack uint64 }
	var (
		mu    sync.Mutex
		recs  [blocks][]wrec
		clock atomic.Uint64
		ids   atomic.Uint64
	)
	put := func(cl *nfsclient.Client, fh nfsclient.FH, first, n int, stable uint32) error {
		id := ids.Add(1)
		data := make([]byte, n*blk)
		for i := 0; i < len(data); i += 8 {
			binary.BigEndian.PutUint64(data[i:], id)
		}
		send := clock.Add(1)
		_, err := cl.Write(fh, uint64(first*blk), stable, data)
		if err != nil {
			return err
		}
		ack := clock.Add(1)
		mu.Lock()
		for b := first; b < first+n; b++ {
			recs[b] = append(recs[b], wrec{id, send, ack})
		}
		mu.Unlock()
		return nil
	}
	cl0, root := e.client(e.addr)
	fh, err := cl0.Create(root, "hot", true)
	if err != nil {
		t.Fatal(err)
	}
	stableFor := func(r *rand.Rand) uint32 {
		if synced && r.IntN(2) == 0 {
			return nfsclient.Unstable
		}
		return 2
	}
	// judge reads the file back and returns what is wrong with its blocks, or "".
	judge := func(when string) string {
		at, err := cl0.Getattr(fh)
		if err != nil {
			t.Fatal(err)
		}
		got, err := cl0.ReadAll(fh, at.Size, 4096)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		for b := 0; b < blocks; b++ {
			var part []byte
			if b*blk < len(got) {
				part = got[b*blk : min((b+1)*blk, len(got))]
			}
			var final uint64
			if len(part) >= 8 {
				final = binary.BigEndian.Uint64(part)
			}
			for i := 0; i+8 <= len(part); i += 8 {
				if binary.BigEndian.Uint64(part[i:]) != final {
					return fmt.Sprintf("%s: block %d is torn: it holds more than one write's bytes", when, b)
				}
			}
			var fin wrec // id 0: the block as it was created, empty
			found := final == 0
			for _, r := range recs[b] {
				if r.id == final {
					fin, found = r, true
				}
			}
			if !found {
				return fmt.Sprintf("%s: block %d holds id %d, which no write to it carried", when, b, final)
			}
			for _, r := range recs[b] {
				if r.send > fin.ack {
					return fmt.Sprintf("%s: block %d holds write %d (acked at %d), but write %d was sent at %d, after it: a lost update or a reordering", when, b, final, fin.ack, r.id, r.send)
				}
			}
		}
		return ""
	}
	var wg sync.WaitGroup
	for id := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl, _ := e.client(e.addr)
			r := rand.New(rand.NewPCG(uint64(id), 3))
			for op := 0; op < size(60, 600); op++ {
				first, n := r.IntN(blocks-2), 1+r.IntN(3)
				if err := put(cl, fh, first, n, stableFor(r)); err != nil {
					t.Errorf("writer %d: %v", id, err)
					return
				}
				if synced && r.IntN(8) == 0 {
					if _, _, err := cl.Commit(fh); err != nil {
						t.Errorf("writer %d commit: %v", id, err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	// Judge the blocks the concurrent phase left, BEFORE the sweep overwrites
	// every one of them: a torn block or a reordered overlapping write is seen
	// here or nowhere.
	if bad := judge("before the sweep"); bad != "" {
		check(t, "M3-concurrent-overlap", true, bad)
		return
	}
	// The quiet sweep: write n by connection A is acknowledged before write n+1
	// by connection B is sent, over every block, twice.
	// In the synced mode the sweep is UNSTABLE, so only the COMMIT makes it
	// durable and the power cut after it can tell a COMMIT that did not sync.
	sweep := uint32(2)
	if synced {
		sweep = nfsclient.Unstable
	}
	cl1, _ := e.client(e.addr)
	for pass := 0; pass < 2; pass++ {
		for b := 0; b < blocks-1; b++ {
			a, c := cl0, cl1
			if (b+pass)%2 == 1 {
				a, c = cl1, cl0
			}
			if err := put(a, fh, b, 2, sweep); err != nil {
				t.Fatal(err)
			}
			if err := put(c, fh, b, 1, sweep); err != nil {
				t.Fatal(err)
			}
		}
	}
	if synced {
		if _, _, err := cl0.Commit(fh); err != nil {
			t.Fatal(err)
		}
		e.syn.Lose() // a power cut right after the last COMMIT
	}
	bad := judge("after the sweep")
	check(t, "M3-concurrent-overlap", bad != "", bad)
}
