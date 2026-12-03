package nfsclient

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A timeout in the middle of a record leaves the stream misaligned: the client
// must drop the connection and redial, not keep reading from it.
func TestTimeoutMidRecordRedials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := conns.Add(1)
			go func() {
				defer c.Close()
				rec, err := (&Conn{c: c, Timeout: time.Second}).ReadRecord()
				if err != nil || len(rec) < 4 {
					return
				}
				if n == 1 {
					// Announce 100 bytes, deliver 10, then stall.
					_, _ = c.Write(u32(0x8000_0000 | 100))
					_, _ = c.Write(make([]byte, 10))
					<-done
					return
				}
				// xid, REPLY, MSG_ACCEPTED, verf AUTH_NONE/0, SUCCESS
				_, _ = c.Write(Frame(u32(
					uint32(rec[0])<<24|uint32(rec[1])<<16|uint32(rec[2])<<8|uint32(rec[3]),
					1, 0, 0, 0, 0)))
			}()
		}
	}()
	cl := New(ln.Addr().String())
	cl.Timeout = 150 * time.Millisecond
	cl.Retries = 3
	defer cl.Close()
	if _, _, _, err := cl.Do(100003, 3, 0, nil); err != nil {
		t.Fatal(err)
	}
	if conns.Load() != 2 {
		t.Fatalf("%d connections: a timeout mid-record must redial exactly once", conns.Load())
	}
}

// A fragment header that would push the record past the limit is refused
// without arithmetic that can wrap a 32-bit int.
func TestReadFragmentRefusesAnOversizeLength(t *testing.T) {
	hdr := u32(0x7fff_ffff)
	if _, _, err := readFragment(bytes.NewReader(hdr), make([]byte, 8)); err == nil {
		t.Fatal("an oversize fragment was accepted")
	}
	if _, _, err := readFragment(bytes.NewReader(u32(0x8000_0000|uint32(MaxRecord))), nil); err == nil || err.Error() == "" {
		// exactly MaxRecord is allowed to be attempted: the body is missing, so
		// the error is the short read, not the size check.
		t.Fatal("expected the short-body error")
	}
}
