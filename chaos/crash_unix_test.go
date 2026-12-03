//go:build unix

package chaos

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	nfs "github.com/go-filesystems/nfs"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// serverProc is a server running in its own process (this test binary in server
// mode), so that it can be killed the way a crash kills it.
type serverProc struct {
	cmd  *exec.Cmd
	addr string
}

func startServerProc(t *testing.T, dir, keyFile string, synced bool, extraEnv ...string) *serverProc {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), envServerDir+"="+dir, envServerKeyFile+"="+keyFile)
	cmd.Env = append(cmd.Env, extraEnv...)
	if synced {
		cmd.Env = append(cmd.Env, envServerSynced+"=1")
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &serverProc{cmd: cmd}
	t.Cleanup(func() { p.kill() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ADDR ") {
		t.Fatalf("server process did not announce itself: %q %v", line, err)
	}
	p.addr = strings.TrimSpace(strings.TrimPrefix(line, "ADDR "))
	return p
}

func (p *serverProc) signal(sig syscall.Signal) {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(sig)
		_ = p.cmd.Wait()
		p.cmd.Process = nil
	}
}

// kill is SIGKILL: the process dies where it stands, the page cache stays.
func (p *serverProc) kill() { p.signal(syscall.SIGKILL) }

// powerCut is SIGTERM to a server in volume mode: it drops whatever was not
// synced and exits.
func (p *serverProc) powerCut() { p.signal(syscall.SIGTERM) }

// crashDir is the state that outlives the server processes: the directory and
// the handle key (so a handle taken before a crash is valid after it).
type crashDir struct {
	dir, keyFile string
	synced       bool
}

func newCrashDir(t *testing.T, synced bool) *crashDir {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "key")
	key, err := nfs.NewHandleKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return &crashDir{dir: t.TempDir(), keyFile: keyFile, synced: synced}
}

func (c *crashDir) start(t *testing.T) *serverProc {
	return startServerProc(t, c.dir, c.keyFile, c.synced)
}

// crashClient talks to a server that may die under it: it gives up quickly.
func crashClient(addr string) *nfsclient.Client {
	cl := nfsclient.New(addr)
	cl.Retries, cl.Timeout = 1, 400*time.Millisecond
	return cl
}

// verifyAfterCrash reads the whole file back through fh (the handle taken
// BEFORE the crash, not a fresh Lookup) from a server that restarted, and
// returns what the oracle objects to: an acknowledged write that is gone, a
// stale block, a size that does not fit the writes.
func verifyAfterCrash(t *testing.T, addr string, fh nfsclient.FH, tr *blockoracle.Tracker) string {
	t.Helper()
	cl := nfsclient.New(addr)
	defer cl.Close()
	start := tr.Tick()
	at, err := cl.Getattr(fh)
	if err != nil {
		return fmt.Sprintf("the handle from before the restart no longer works: %v", err)
	}
	data, err := cl.ReadAll(fh, at.Size, 32*1024)
	if err != nil {
		t.Fatalf("read after the restart: %v", err)
	}
	got := len(data) / blockSize
	vs := tr.CheckSize(start, at.Size)
	vs = append(vs, tr.CheckRead(start, 0, data[:got*blockSize])...)
	vs = append(vs, tr.CheckMissing(start, got, tr.Blocks()-got)...)
	if len(vs) == 0 {
		return ""
	}
	return fmt.Sprintf("%d violations after the restart, first: %v", len(vs), vs[0])
}

// I1 under a real crash. Writers overwrite blocks of one file with FILE_SYNC
// while the server process is killed WHILE their writes are in flight, at a
// random point (alternate rounds: after the last reply, with nothing in flight,
// which is where a reply sent before the data reached the file shows). After
// each restart every block is judged by the oracle through the handle taken
// before the crash: a FILE_SYNC write acknowledged before the kill must be
// there, or have been replaced by a later write, never be stale or absent.
// (A process kill keeps the page cache; surviving power loss is the backing
// store's property, tested with the volume mode below.)
func TestSigkillWhileWritesAreInFlight(t *testing.T) {
	cd := newCrashDir(t, false)
	srv := cd.start(t)
	cl := crashClient(srv.addr)
	root, err := cl.Mount("/")
	if err != nil {
		t.Fatal(err)
	}
	fh, err := cl.Create(root, "data", true)
	if err != nil {
		t.Fatal(err)
	}
	const writers, each = 4, 8
	tr := blockoracle.NewTracker(9, blockSize)
	// Fill every block once, so that what follows overwrites.
	for b := 0; b < writers*each; b++ {
		w := tr.Begin(99, b, 1)
		if res, err := cl.Write(fh, w.Offset(), nfsclient.FileSync, w.Data()); err != nil || res.Status != 0 {
			t.Fatalf("fill block %d: %+v %v", b, res, err)
		}
		w.Ack()
	}
	cl.Close()
	rng := rand.New(rand.NewPCG(5, 6))
	cutRounds := 0
	for round := 0; round < size(6, 40); round++ {
		midFlight := round%2 == 0
		var wg sync.WaitGroup
		var acked sync.Map
		var cut atomic.Int64 // writes whose reply never came: the kill reached them
		for id := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := crashClient(srv.addr)
				defer c.Close()
				r := rand.New(rand.NewPCG(uint64(round), uint64(id)))
				for op := 0; op < 400; op++ {
					n := 1 + r.IntN(4)
					first := id*each + r.IntN(each-n+1)
					w := tr.Begin(uint32(id+1), first, n)
					res, err := c.Write(fh, w.Offset(), nfsclient.FileSync, w.Data())
					switch {
					case err != nil:
						w.Fail()
						cut.Add(1)
						return
					case res.Status != 0 || int(res.Count) != len(w.Data()):
						w.Reject()
					default:
						w.Ack()
						acked.Store(id, true)
					}
					if !midFlight && op == 20 {
						return
					}
				}
			}()
		}
		if midFlight {
			time.Sleep(time.Duration(10+rng.IntN(90)) * time.Millisecond)
			srv.kill()
		}
		wg.Wait()
		srv.kill() // after the last reply when not mid-flight
		if midFlight && cut.Load() == 0 {
			// The writers finished before the kill: this round was a kill
			// after the writes, and does not count as mid-flight.
			midFlight = false
		} else if midFlight {
			cutRounds++
		}
		if _, ok := acked.Load(0); !ok && !midFlight {
			t.Fatalf("round %d: nothing was acknowledged", round)
		}
		srv = cd.start(t)
		if d := verifyAfterCrash(t, srv.addr, fh, tr); d != "" {
			check(t, "I1-sigkill", true, fmt.Sprintf("round %d (mid-flight %v): %s", round, midFlight, d))
			return
		}
	}
	if cutRounds == 0 {
		t.Fatal("no kill ever cut a write off: every 'mid-flight' round was a kill after the writes")
	}
	t.Logf("%d mid-flight rounds cut a write off", cutRounds)
	check(t, "I1-sigkill", false, "")
}

// A power cut between an UNSTABLE WRITE and its COMMIT loses the write, and the
// restarted server must say so by changing the verifier, so that the client
// sends the batch again (RFC 1813 §3.3.7). Here the client does, the loss of a
// resent batch is a failure, and the test asserts that both ways (committed
// and resent) happened, so the FILE_SYNC half cannot satisfy it alone.
func TestPowerCutLosesUncommittedBatchesAndTheClientResends(t *testing.T) {
	cd := newCrashDir(t, true)
	srv := cd.start(t)
	cl := crashClient(srv.addr)
	defer func() { cl.Close() }()
	root, err := cl.Mount("/")
	if err != nil {
		t.Fatal(err)
	}
	fh, err := cl.Create(root, "data", true)
	if err != nil {
		t.Fatal(err)
	}
	tr := blockoracle.NewTracker(7, blockSize)
	rng := rand.New(rand.NewPCG(8, 9))
	committed, resent := 0, 0
	for b := 0; b < size(16, 80); b++ {
		first, k := rng.IntN(24), 1+rng.IntN(4)
		var weak []*blockoracle.Write
		var verfs [][8]byte
		for j := range k {
			w := tr.Begin(1, first+j, 1)
			res, err := cl.Write(fh, w.Offset(), nfsclient.Unstable, w.Data())
			if err != nil || res.Status != 0 || int(res.Count) != len(w.Data()) {
				t.Fatalf("batch %d: unstable write: %+v %v", b, res, err)
			}
			if res.Committed != nfsclient.Unstable {
				t.Fatalf("the volume mode answered %d, not UNSTABLE: the commit path is not reached", res.Committed)
			}
			w.AckUnstable()
			weak, verfs = append(weak, w), append(verfs, res.Verf)
		}
		if b%2 == 1 {
			srv.powerCut()
			srv = cd.start(t)
			cl.Close()
			cl = crashClient(srv.addr)
		}
		st, verf, err := cl.Commit(fh)
		for i, w := range weak {
			if err == nil && st == 0 && verf == verfs[i] {
				w.Committed()
				committed++
				continue
			}
			resent++
			w.Resend()
			res, err := cl.Write(fh, w.Offset(), nfsclient.FileSync, w.Data())
			switch {
			case err != nil:
				w.Fail()
			case res.Status != 0 || int(res.Count) != len(w.Data()):
				w.Reject()
			default:
				w.Ack()
			}
		}
	}
	if committed == 0 || resent == 0 {
		t.Fatalf("%d blocks committed and %d resent: the test must exercise both", committed, resent)
	}
	srv.powerCut()
	srv = cd.start(t)
	d := verifyAfterCrash(t, srv.addr, fh, tr)
	check(t, "I1-powercut-commit", d != "", d)
}
