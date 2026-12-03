package chaos

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"sync"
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
func TestModelBasedAcrossConnections(t *testing.T) {
	for seed := uint64(1); seed <= uint64(size(2, 10)); seed++ {
		e := newEnv(t)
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

// M3: concurrent overlapping writes. Every WRITE fills one 512-byte block run
// with a single tag, so after all connections are done each block must hold ONE
// tag, and a tag that some write to that block carried: a torn block, or a
// value nobody wrote, is a lost-update or interleaving defect. The workload is
// concurrent, so the model is not exact; the check is that the final state is
// one of the legal serialisations per block.
func TestConcurrentOverlappingWritesAreLinearizablePerBlock(t *testing.T) {
	e := newEnv(t)
	const blk, blocks, writers = 512, 12, 4
	cl0, root := e.client(e.addr)
	fh, err := cl0.Create(root, "hot", true)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	legal := make([]map[byte]bool, blocks)
	for i := range legal {
		legal[i] = map[byte]bool{0: true}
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
				tag := byte(1 + id*60 + op%60)
				data := bytes.Repeat([]byte{tag}, n*blk)
				mu.Lock()
				for b := first; b < first+n; b++ {
					legal[b][tag] = true
				}
				mu.Unlock()
				if _, err := cl.Write(fh, uint64(first*blk), 2, data); err != nil {
					t.Errorf("writer %d: %v", id, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	at, err := cl0.Getattr(fh)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cl0.ReadAll(fh, at.Size, 4096)
	if err != nil {
		t.Fatal(err)
	}
	bad := ""
	for b := 0; b*blk < len(got) && b < blocks && bad == ""; b++ {
		part := got[b*blk : min((b+1)*blk, len(got))]
		if !bytes.Equal(part, bytes.Repeat(part[:1], len(part))) {
			bad = fmt.Sprintf("block %d is torn: it holds more than one write's bytes", b)
		} else if !legal[b][part[0]] {
			bad = fmt.Sprintf("block %d holds tag %d, which no write to it carried", b, part[0])
		}
	}
	check(t, "M3-concurrent-overlap", bad != "", bad)
}
