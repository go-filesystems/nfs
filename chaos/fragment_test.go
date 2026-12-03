package chaos

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/xdr"

	"github.com/go-filesystems/nfs/chaos/internal/blockoracle"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

func getattrCall(xid uint32, fh nfsclient.FH) []byte {
	e := xdr.NewEncoder(nil)
	e.Opaque(fh)
	return nfsclient.BuildCall(xid, nfsclient.ProgNFS, 3, nfsclient.ProcGetattr, e.Bytes())
}

func replyStatus(t *testing.T, c *nfsclient.Conn, xid uint32) uint32 {
	t.Helper()
	res, err := c.AwaitReply(xid)
	if err != nil {
		t.Fatalf("xid %d: %v", xid, err)
	}
	return nfsclient.StatusOf(res)
}

// RFC 5531 §11: a record is a sequence of fragments, the last one marked.
// Every layout below must be reassembled into one call and answered once.
func TestFragmentedRecords(t *testing.T) {
	e := newEnv(t)
	_, root := e.client(e.addr)
	msg := func(xid uint32) []byte { return getattrCall(xid, root) }

	t.Run("fixed chunk sizes", func(t *testing.T) {
		for _, chunk := range []int{1, 2, 3, 4, 5, 7, 13, 64} {
			c, err := nfsclient.Dial(e.addr)
			if err != nil {
				t.Fatal(err)
			}
			xid := nfsclient.NextXID()
			if err := c.SendRaw(nfsclient.FrameSplit(msg(xid), chunk)); err != nil {
				t.Fatal(err)
			}
			if st := replyStatus(t, c, xid); st != 0 {
				t.Errorf("chunk %d: status %d", chunk, st)
			}
			c.Close()
		}
	})

	t.Run("boundary inside the record mark", func(t *testing.T) {
		for cut := 1; cut <= 3; cut++ {
			c, err := nfsclient.Dial(e.addr)
			if err != nil {
				t.Fatal(err)
			}
			xid := nfsclient.NextXID()
			b := nfsclient.Frame(msg(xid))
			if err := c.SendRaw(b[:cut]); err != nil {
				t.Fatal(err)
			}
			time.Sleep(30 * time.Millisecond)
			if err := c.SendRaw(b[cut:]); err != nil {
				t.Fatal(err)
			}
			if st := replyStatus(t, c, xid); st != 0 {
				t.Errorf("cut %d: status %d", cut, st)
			}
			c.Close()
		}
	})

	t.Run("one byte at a time", func(t *testing.T) {
		c, err := nfsclient.Dial(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		xid := nfsclient.NextXID()
		for _, b := range nfsclient.FrameSplit(msg(xid), 3) {
			if err := c.SendRaw([]byte{b}); err != nil {
				t.Fatal(err)
			}
		}
		if st := replyStatus(t, c, xid); st != 0 {
			t.Errorf("status %d", st)
		}
	})

	t.Run("no reply before the last fragment", func(t *testing.T) {
		c, err := nfsclient.Dial(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		xid := nfsclient.NextXID()
		m := msg(xid)
		half := len(m) / 2
		var first []byte
		first = binary.BigEndian.AppendUint32(first, uint32(half)) // not last
		first = append(first, m[:half]...)
		if err := c.SendRaw(first); err != nil {
			t.Fatal(err)
		}
		c.Timeout = 150 * time.Millisecond
		if rec, err := c.ReadRecord(); err == nil {
			t.Fatalf("answered %d bytes before the last fragment arrived", len(rec))
		} else if ne := net.Error(nil); !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("connection broke on a non-last fragment: %v", err)
		}
		c.Timeout = 3 * time.Second
		var last []byte
		last = binary.BigEndian.AppendUint32(last, 0x8000_0000|uint32(len(m)-half))
		last = append(last, m[half:]...)
		if err := c.SendRaw(last); err != nil {
			t.Fatal(err)
		}
		if st := replyStatus(t, c, xid); st != 0 {
			t.Errorf("status %d", st)
		}
	})

	t.Run("zero-length fragments between", func(t *testing.T) {
		c, err := nfsclient.Dial(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		xid := nfsclient.NextXID()
		m := msg(xid)
		var b []byte
		b = append(b, 0, 0, 0, 0) // empty, not last
		b = binary.BigEndian.AppendUint32(b, uint32(len(m)/2))
		b = append(b, m[:len(m)/2]...)
		b = append(b, 0, 0, 0, 0)
		b = binary.BigEndian.AppendUint32(b, 0x8000_0000|uint32(len(m)-len(m)/2))
		b = append(b, m[len(m)/2:]...)
		if err := c.SendRaw(b); err != nil {
			t.Fatal(err)
		}
		if st := replyStatus(t, c, xid); st != 0 {
			t.Errorf("status %d", st)
		}
	})

	t.Run("pipelined: fragmented record then a whole one in one write", func(t *testing.T) {
		c, err := nfsclient.Dial(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		x1, x2 := nfsclient.NextXID(), nfsclient.NextXID()
		b := append(nfsclient.FrameSplit(msg(x1), 5), nfsclient.Frame(msg(x2))...)
		if err := c.SendRaw(b); err != nil {
			t.Fatal(err)
		}
		if st := replyStatus(t, c, x2); st != 0 {
			t.Errorf("second: %d", st)
		}
		// x1's reply may have arrived first and been skipped by x2's wait.
	})
}

// A WRITE whose body is carried by many small fragments lands intact.
func TestFragmentedWrite(t *testing.T) {
	e := newEnv(t)
	cl, root := e.client(e.addr)
	fh, err := cl.Create(root, "frag", false)
	if err != nil {
		t.Fatal(err)
	}
	tr := blockoracle.NewTracker(9, blockSize)
	w := tr.Begin(1, 0, 3)
	c, err := nfsclient.Dial(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	xid := nfsclient.NextXID()
	call := nfsclient.BuildCall(xid, nfsclient.ProgNFS, 3, nfsclient.ProcWrite,
		nfsclient.WriteArgs(fh, 0, nfsclient.FileSync, w.Data()))
	if err := c.SendRaw(nfsclient.FrameSplit(call, 1)); err != nil { // 12k fragments of one byte
		t.Fatal(err)
	}
	res, err := c.AwaitReply(xid)
	if err != nil {
		t.Fatal(err)
	}
	wr, err := nfsclient.ParseWrite(res)
	if err != nil || wr.Status != 0 || int(wr.Count) != len(w.Data()) {
		t.Fatalf("write: %+v %v", wr, err)
	}
	w.Ack()
	got, err := cl.ReadAll(fh, uint64(len(w.Data())), 32768)
	if err != nil || !bytes.Equal(got, w.Data()) {
		t.Fatalf("read back differs (%v): %v", err, tr.CheckRead(tr.Tick(), 0, got))
	}
}

// Fragmented records that are too big in total are refused, not buffered
// without limit: the connection is closed, and the process memory stays bound.
func TestFragmentBomb(t *testing.T) {
	e := newEnv(t)
	c, err := nfsclient.Dial(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// 1 MiB non-last fragments, never a last one: the server must stop at its
	// record limit and close.
	frag := make([]byte, 4+1<<20)
	binary.BigEndian.PutUint32(frag, 1<<20)
	closed := false
	for i := 0; i < 64; i++ {
		if err := c.SendRaw(frag); err != nil {
			closed = true
			break
		}
	}
	if !closed {
		c.Timeout = 2 * time.Second
		_, err := c.ReadRecord()
		closed = err != nil && !isTimeout(err)
	}
	if !closed {
		t.Fatal("64 MiB of never-ending record was neither refused nor closed")
	}
	// The server is still serving others.
	cl, _ := e.client(e.addr)
	_ = cl
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

var _ = os.Getenv
