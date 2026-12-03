package chaos

import (
	"fmt"
	"net"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

func heapInUse() uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// hostileFraming opens conns connections to addr that (a) claim a 2 GiB record
// and never send it, or (b) stream never-ending non-final fragments, and
// returns the bytes sent, how many (b) connections were never refused, and the
// idle (a) connections for the caller to close.
func hostileFraming(addr string, conns int) (sent, neverRefused int64, idle []net.Conn) {
	var wg sync.WaitGroup
	var sentTotal, never atomic.Int64
	var mu sync.Mutex
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			if i%2 == 0 {
				// (a) a final fragment claiming 0x7fffffff bytes, then silence.
				_, _ = c.Write([]byte{0xff, 0xff, 0xff, 0xff})
				mu.Lock()
				idle = append(idle, c)
				mu.Unlock()
				return
			}
			// (b) 1 MiB non-final fragments until the server refuses.
			defer c.Close()
			chunk := make([]byte, 4+1<<20)
			chunk[1], chunk[2] = 0x10, 0x00 // length 1 MiB, not the last
			limit := 64 << 20
			sent := 0
			for sent < limit {
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				n, err := c.Write(chunk)
				sent += n
				sentTotal.Add(int64(n))
				if err != nil {
					return
				}
			}
			never.Add(1)
		}(i)
	}
	wg.Wait()
	return sentTotal.Load(), never.Load(), idle
}

// R1: hostile framing cannot make the server hold unbounded memory. Many
// connections that (a) claim a 2 GiB record and never send it, or (b) stream
// never-ending non-final fragments, are bounded; the heap grows by a small
// fixed amount and the server keeps serving. The test runs under a Go memory
// limit so a regression fails by exhaustion of the limit rather than of the host.
func TestFramingBombIsBounded(t *testing.T) {
	prev := debug.SetMemoryLimit(1 << 30)
	defer debug.SetMemoryLimit(prev)

	e := newEnv(t)
	cl, root := e.client(e.addr)
	before := heapInUse()

	conns := size(32, 256)
	sent, neverRefused, idle := hostileFraming(e.addr, conns)
	if neverRefused != 0 {
		t.Errorf("R1: %d connections streamed 64 MiB of one record without being refused", neverRefused)
	}
	after := heapInUse()
	growth := int64(after) - int64(before)
	t.Logf("%d connections, %d MiB sent, heap %d -> %d KiB", conns, sent>>20, before>>10, after>>10)
	check(t, "R1-framing-bomb-heap", growth > 192<<20, fmt.Sprintf("heap grew by %d MiB under hostile framing", growth>>20))
	for _, c := range idle {
		c.Close()
	}
	if _, err := cl.Getattr(root); err != nil {
		t.Fatalf("the server stopped serving: %v", err)
	}
	// And a fresh connection is still answered in time.
	c, err := nfsclient.Dial(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	xid := nfsclient.NextXID()
	if err := c.SendRaw(nfsclient.Frame(getattrCall(xid, root))); err != nil {
		t.Fatal(err)
	}
	_ = c.Raw().SetReadDeadline(time.Now().Add(5 * time.Second))
	if st := replyStatus(t, c, xid); st != 0 {
		t.Fatalf("status %d", st)
	}
}
