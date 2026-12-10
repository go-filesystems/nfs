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

// stalledRecords opens conns connections that each send a record of the
// largest size the server accepts, all but its last byte, and returns them
// once the server has had the time to read what it will: (c), the framing that
// is never refused, because nothing in it is wrong yet. Each holds a call's
// share of the server until the caller closes it.
func stalledRecords(addr string, conns int) []net.Conn {
	// A non-final fragment of 1 MiB, then a final one a byte short: 2 MiB.
	chunk := make([]byte, 2*(4+1<<20)-1)
	chunk[1] = 0x10
	chunk[4+1<<20], chunk[4+1<<20+1] = 0x80, 0x10
	var wg sync.WaitGroup
	var mu sync.Mutex
	var held []net.Conn
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			// A server that has no room left stops reading, so this may
			// block: it is the server's refusal, not an error of the test.
			_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_, _ = c.Write(chunk)
		}()
	}
	wg.Wait()
	time.Sleep(time.Second)
	return held
}

// stalledConns is how many records [stalledRecords] holds in the bomb tests:
// more than the calls the server takes at once (128), each of 2 MiB, so 256 MiB
// asked of a record budget of 160 MiB.
const stalledConns = 200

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

	// (c) records of the largest size, stalled a byte from their end. The
	// heap is read WHILE they are held: what they hold is bounded by the
	// record budget (160 MiB), not by 128 calls times what one record grew to.
	held := stalledRecords(e.addr, stalledConns)
	during := heapInUse()
	for _, c := range held {
		c.Close()
	}
	growth = int64(during) - int64(before)
	t.Logf("%d stalled records of 2 MiB: live heap %d -> %d KiB", len(held), before>>10, during>>10)
	check(t, "R1-stalled-records-heap", growth > 192<<20, fmt.Sprintf("live heap grew by %d MiB under %d stalled records", growth>>20, len(held)))
	check(t, "R1-stalled-records-charged", growth < 96<<20, fmt.Sprintf("live heap grew by only %d MiB: the records were not held, so the bound was not tested", growth>>20))
	if _, err := cl.Getattr(root); err != nil {
		t.Fatalf("the server stopped serving after the stalled records: %v", err)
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
