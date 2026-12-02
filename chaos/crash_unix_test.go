//go:build unix

package chaos

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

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

func startServerProc(t *testing.T, dir, keyFile string) *serverProc {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), envServerDir+"="+dir, envServerKeyFile+"="+keyFile)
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

func (p *serverProc) kill() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGKILL)
		_ = p.cmd.Wait()
		p.cmd.Process = nil
	}
}

// I1 under a real crash: every write the server acknowledged as stable (FILE_SYNC,
// or UNSTABLE followed by a COMMIT whose verifier did not change) is in the file
// after the server PROCESS is killed with SIGKILL and a new one starts over the
// same directory and key. (A process kill keeps the page cache; surviving power
// loss is a property of the backing store and is out of scope here.)
func TestSigkillKeepsAcknowledgedWrites(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "key")
	key, err := nfs.NewHandleKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := startServerProc(t, dir, keyFile)
	cl := nfsclient.New(srv.addr)
	defer cl.Close()
	root, err := cl.Mount("/")
	if err != nil {
		t.Fatal(err)
	}
	fh, err := cl.Create(root, "data", true)
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(i int) blockoracle.Stamp {
		return blockoracle.Stamp{FileID: 9, Gen: uint64(i + 1), Writer: 1}
	}
	n := size(64, 512)
	var acked []int
	var pending []int
	var verf [8]byte
	for i := 0; i < n; i++ {
		blk := make([]byte, blockSize)
		blockoracle.Encode(blk, stamp(i), uint64(i)*blockSize)
		if i%2 == 0 {
			w, err := cl.Write(fh, uint64(i)*blockSize, 2, blk)
			if err != nil || w.Status != 0 || int(w.Count) != blockSize {
				t.Fatalf("block %d: %+v %v", i, w, err)
			}
			acked = append(acked, i)
			continue
		}
		w, err := cl.Write(fh, uint64(i)*blockSize, 0, blk)
		if err != nil || w.Status != 0 {
			t.Fatalf("block %d: %+v %v", i, w, err)
		}
		if len(pending) == 0 {
			verf = w.Verf
		}
		pending = append(pending, i)
		if len(pending) == 8 || i == n-1 {
			st, v, err := cl.Commit(fh)
			if err != nil || st != 0 {
				t.Fatalf("commit: %d %v", st, err)
			}
			if v == verf {
				acked = append(acked, pending...)
			}
			pending = nil
		}
	}
	if len(acked) < n/2 {
		t.Fatalf("only %d of %d blocks acknowledged", len(acked), n)
	}

	srv.kill()
	srv2 := startServerProc(t, dir, keyFile)
	cl3 := nfsclient.New(srv2.addr)
	defer cl3.Close()
	root3, err := cl3.Mount("/")
	if err != nil {
		t.Fatal(err)
	}
	fh3, err := cl3.Lookup(root3, "data")
	if err != nil {
		t.Fatal(err)
	}
	lost := ""
	for _, i := range acked {
		b, _, err := cl3.Read(fh3, uint64(i)*blockSize, blockSize)
		if err != nil {
			t.Fatal(err)
		}
		h, c := blockoracle.Decode(b)
		if c != blockoracle.ClassOK || h.Stamp != stamp(i) || h.Offset != uint64(i)*blockSize {
			lost = fmt.Sprintf("block %d acknowledged before the kill is %v (%+v) after the restart", i, c, h)
			break
		}
	}
	check(t, "I1-sigkill", lost != "", lost)
}
