package nfsclient

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/xdr"
)

func u32(v ...uint32) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func opaque(b []byte) []byte {
	out := cat(u32(uint32(len(b))), b)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

// fattr builds an 84-byte fattr3 with the fields readFattr reads.
func fattr(typ, mode uint32, size uint64, ms, mn uint32) []byte {
	b := make([]byte, 84)
	binary.BigEndian.PutUint32(b[0:], typ)
	binary.BigEndian.PutUint32(b[4:], mode)
	binary.BigEndian.PutUint64(b[20:], size)
	binary.BigEndian.PutUint32(b[64:], ms)
	binary.BigEndian.PutUint32(b[68:], mn)
	return b
}

// act tells the scripted server what to do with one call.
type act struct {
	res   []byte // result bytes after the accepted-reply header
	none  bool   // send nothing
	close bool   // close the connection instead
	raw   []byte // send these bytes (already framed) instead of a reply
}

type script struct {
	ln    net.Listener
	calls atomic.Int32
	h     func(n int, xid, proc uint32, args []byte) act
	xids  chan uint32
}

func newScript(t *testing.T, h func(n int, xid, proc uint32, args []byte) act) *script {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &script{ln: ln, h: h, xids: make(chan uint32, 256)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				cn := &Conn{c: c, Timeout: 5 * time.Second}
				for {
					rec, err := cn.ReadRecord()
					if err != nil || len(rec) < 40 {
						return
					}
					xid := binary.BigEndian.Uint32(rec)
					proc := binary.BigEndian.Uint32(rec[20:])
					n := int(s.calls.Add(1))
					s.xids <- xid
					a := h(n, xid, proc, rec[40:])
					switch {
					case a.close:
						return
					case a.none:
					case a.raw != nil:
						c.Write(a.raw)
					default:
						c.Write(Frame(cat(u32(xid, 1, 0, 0, 0, 0), a.res)))
					}
				}
			}()
		}
	}()
	return s
}

func (s *script) addr() string { return s.ln.Addr().String() }

func ok(res []byte) func(int, uint32, uint32, []byte) act {
	return func(int, uint32, uint32, []byte) act { return act{res: res} }
}

func fast(t *testing.T, s *script) *Client {
	t.Helper()
	cl := New(s.addr())
	cl.Timeout = 150 * time.Millisecond
	cl.Retries = 3
	t.Cleanup(cl.Close)
	return cl
}

func TestNextXIDIsUnique(t *testing.T) {
	a, b := NextXID(), NextXID()
	if a == b || b != a+1 {
		t.Fatal(a, b)
	}
}

func TestFrameAndBuildCall(t *testing.T) {
	if !bytes.Equal(Frame([]byte("ab")), []byte{0x80, 0, 0, 2, 'a', 'b'}) {
		t.Fatal("Frame")
	}
	c := BuildCall(7, ProgNFS, 3, ProcRead, []byte{9, 9, 9, 9})
	want := u32(7, 0, 2, ProgNFS, 3, ProcRead, 0, 0, 0, 0)
	want = append(want, 9, 9, 9, 9)
	if !bytes.Equal(c, want) {
		t.Fatalf("% x", c)
	}
}

func TestFrameSplit(t *testing.T) {
	msg := []byte("0123456789")
	got := FrameSplit(msg, 4)
	want := cat(u32(4), msg[:4], u32(4), msg[4:8], u32(0x80000002), msg[8:])
	if !bytes.Equal(got, want) {
		t.Fatalf("% x", got)
	}
	// A chunk that divides the message exactly ends with a full last fragment.
	if got := FrameSplit(msg[:8], 4); !bytes.Equal(got, cat(u32(4), msg[:4], u32(0x80000004), msg[4:8])) {
		t.Fatalf("% x", got)
	}
	// chunk below 1 is one byte per fragment; chunk above len is one fragment.
	if got := FrameSplit([]byte("ab"), 0); !bytes.Equal(got, cat(u32(1), []byte("a"), u32(0x80000001), []byte("b"))) {
		t.Fatalf("% x", got)
	}
	if got := FrameSplit([]byte("ab"), 99); !bytes.Equal(got, Frame([]byte("ab"))) {
		t.Fatalf("% x", got)
	}
	if got := FrameSplit(nil, 4); !bytes.Equal(got, u32(0x80000000)) {
		t.Fatalf("empty: % x", got)
	}
}

func pipeConn(t *testing.T) (*Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return &Conn{c: a, Timeout: 30 * time.Second}, b
}

func TestReadRecord(t *testing.T) {
	c, peer := pipeConn(t)
	go peer.Write(cat(u32(3), []byte("abc"), u32(0x80000002), []byte("de")))
	got, err := c.ReadRecord()
	if err != nil || string(got) != "abcde" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestReadRecordRefusals(t *testing.T) {
	c, peer := pipeConn(t)
	go peer.Write(u32(0x80000000 | (MaxRecord + 1)))
	if _, err := c.ReadRecord(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized: %v", err)
	}
	// Fragments that sum over the cap, none of them over it alone.
	c2, peer2 := pipeConn(t)
	go func() {
		chunk := make([]byte, 8<<20)
		for i := 0; i < 3; i++ {
			peer2.Write(u32(uint32(len(chunk))))
			peer2.Write(chunk)
		}
	}()
	if _, err := c2.ReadRecord(); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("summed: %v", err)
	}
	// Truncated header, truncated body.
	c3, peer3 := pipeConn(t)
	go func() { peer3.Write([]byte{0, 0}); peer3.Close() }()
	if _, err := c3.ReadRecord(); err == nil {
		t.Fatal("short header")
	}
	c4, peer4 := pipeConn(t)
	go func() { peer4.Write(cat(u32(0x80000005), []byte("a"))); peer4.Close() }()
	if _, err := c4.ReadRecord(); err == nil {
		t.Fatal("short body")
	}
}

func reply(xid uint32, parts ...[]byte) []byte { return Frame(cat(parts...)) }

func TestAwaitReply(t *testing.T) {
	c, peer := pipeConn(t)
	go func() {
		// A late duplicate of another xid, then ours.
		peer.Write(Frame(cat(u32(5, 1, 0, 0, 0, 0), []byte("late"))))
		peer.Write(Frame(cat(u32(6, 1, 0, 0, 0, 0), []byte("mine"))))
	}()
	res, err := c.AwaitReply(6)
	if err != nil || string(res) != "mine" {
		t.Fatalf("%q %v", res, err)
	}
}

func TestAwaitReplyRejections(t *testing.T) {
	cases := []struct {
		name string
		rec  []byte
		want string
	}{
		{"not a reply", cat(u32(6, 0, 0, 0, 0, 0)), "denied"},
		{"msg denied", cat(u32(6, 1, 1)), "denied"},
		{"proc unavail", cat(u32(6, 1, 0, 0, 0, 3)), "accept_stat 3"},
		{"no xid", []byte{1}, ""},
		{"no verf body", cat(u32(6, 1, 0, 0)), ""},
		{"verf body cut", cat(u32(6, 1, 0, 0, 8), []byte{1}), ""},
		{"no accept", cat(u32(6, 1, 0, 0, 0)), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cn, peer := pipeConn(t)
			go peer.Write(Frame(c.rec))
			_, err := cn.AwaitReply(6)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v", err)
			}
		})
	}
	// A read failure while waiting is returned.
	cn, peer := pipeConn(t)
	peer.Close()
	if _, err := cn.AwaitReply(6); err == nil {
		t.Fatal("closed peer")
	}
}

func TestDialSendCall(t *testing.T) {
	if _, err := Dial("127.0.0.1:1"); err == nil {
		t.Fatal("dial of a closed port")
	}
	s := newScript(t, ok(u32(0)))
	c, err := Dial(s.addr())
	if err != nil {
		t.Fatal(err)
	}
	if c.Raw() == nil {
		t.Fatal("Raw")
	}
	if err := c.SendCall(77, ProgNFS, 3, ProcGetattr, nil); err != nil {
		t.Fatal(err)
	}
	if res, err := c.AwaitReply(77); err != nil || !bytes.Equal(res, u32(0)) {
		t.Fatalf("% x %v", res, err)
	}
	if err := c.SendRaw(Frame(BuildCall(78, ProgNFS, 3, ProcGetattr, nil))); err != nil {
		t.Fatal(err)
	}
	if res, err := c.AwaitReply(78); err != nil || !bytes.Equal(res, u32(0)) {
		t.Fatalf("% x %v", res, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.SendCall(1, 1, 1, 1, nil); err == nil {
		t.Fatal("send on a closed conn")
	}
}

func TestDoRetransmitsTheSameXID(t *testing.T) {
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		if n < 3 {
			return act{none: true}
		}
		return act{res: u32(0)}
	})
	cl := fast(t, s)
	xid, sends, res, err := cl.Do(ProgNFS, 3, ProcGetattr, nil)
	if err != nil || sends != 3 || !bytes.Equal(res, u32(0)) {
		t.Fatalf("sends %d %v", sends, err)
	}
	close(s.xids)
	for x := range s.xids {
		if x != xid {
			t.Fatalf("retransmit used xid %d, want %d", x, xid)
		}
	}
}

func TestDoRedialsAfterAReset(t *testing.T) {
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		if n == 1 {
			return act{close: true}
		}
		return act{res: u32(0)}
	})
	cl := fast(t, s)
	_, sends, _, err := cl.Do(ProgNFS, 3, ProcGetattr, nil)
	if err != nil || sends != 2 {
		t.Fatalf("sends %d %v", sends, err)
	}
}

func TestDoGivesUp(t *testing.T) {
	s := newScript(t, func(int, uint32, uint32, []byte) act { return act{none: true} })
	cl := fast(t, s)
	cl.Retries = 2
	_, sends, _, err := cl.Do(ProgNFS, 3, ProcGetattr, nil)
	if err == nil || sends != 3 || !strings.Contains(err.Error(), "no reply after 3 sends") {
		t.Fatalf("sends %d %v", sends, err)
	}
	// Unreachable server.
	cl2 := New("127.0.0.1:1")
	cl2.Retries = 1
	if _, _, _, err := cl2.Do(1, 1, 1, nil); err == nil {
		t.Fatal("no server")
	}
	// A hard error (not a timeout) closes the connection; a timeout keeps it.
	s2 := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		if n == 1 {
			return act{raw: Frame(cat(u32(xid, 1, 1)))} // denied: reset, resend
		}
		return act{res: u32(0)}
	})
	cl3 := fast(t, s2)
	if _, sends, _, err := cl3.Do(ProgNFS, 3, ProcGetattr, nil); err != nil || sends != 2 {
		t.Fatalf("%d %v", sends, err)
	}
}

func TestDoKeepsTheConnectionOnTimeout(t *testing.T) {
	var conns atomic.Int32
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				cn := &Conn{c: c, Timeout: 5 * time.Second}
				first := true
				for {
					rec, err := cn.ReadRecord()
					if err != nil || len(rec) < 4 {
						return
					}
					if first {
						first = false
						continue
					}
					c.Write(Frame(cat(u32(binary.BigEndian.Uint32(rec), 1, 0, 0, 0, 0), u32(0))))
				}
			}()
		}
	}()
	cl := New(ln.Addr().String())
	cl.Timeout = 100 * time.Millisecond
	defer cl.Close()
	if _, sends, _, err := cl.Do(ProgNFS, 3, ProcGetattr, nil); err != nil || sends != 2 {
		t.Fatalf("%d %v", sends, err)
	}
	if conns.Load() != 1 {
		t.Fatalf("a timeout redialled: %d connections", conns.Load())
	}
}

func TestCloseAndResetAreIdempotent(t *testing.T) {
	cl := New("127.0.0.1:1")
	cl.Close()
	cl.Reset()
	s := newScript(t, ok(u32(0)))
	cl = fast(t, s)
	cl.Do(1, 1, 1, nil)
	if cl.conn == nil {
		t.Fatal("no connection after a call")
	}
	cl.Reset()
	if cl.conn != nil {
		t.Fatal("Reset left the connection")
	}
}

func TestMount(t *testing.T) {
	s := newScript(t, ok(cat(u32(0), opaque([]byte("rootfh")))))
	cl := fast(t, s)
	fh, err := cl.Mount("/")
	if err != nil || string(fh) != "rootfh" {
		t.Fatalf("%q %v", fh, err)
	}
	s2 := newScript(t, ok(u32(13)))
	if _, err := fast(t, s2).Mount("/"); err == nil || !strings.Contains(err.Error(), "status 13") {
		t.Fatal(err)
	}
	s3 := newScript(t, func(int, uint32, uint32, []byte) act { return act{none: true} })
	cl3 := fast(t, s3)
	cl3.Retries = 0
	if _, err := cl3.Mount("/"); err == nil {
		t.Fatal("no reply")
	}
}

func TestLookupGetattr(t *testing.T) {
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		switch proc {
		case ProcLookup:
			if bytes.Contains(args, []byte("missing")) {
				return act{res: u32(ErrNoEnt)}
			}
			return act{res: cat(u32(0), opaque([]byte("child")))}
		case ProcGetattr:
			if bytes.Contains(args, []byte("bad")) {
				return act{res: u32(ErrStale)}
			}
			return act{res: cat(u32(0), fattr(1, 0o644, 4096, 11, 22))}
		}
		return act{close: true}
	})
	cl := fast(t, s)
	fh, err := cl.Lookup(FH("dir"), "x")
	if err != nil || string(fh) != "child" {
		t.Fatalf("%q %v", fh, err)
	}
	if _, err := cl.Lookup(FH("dir"), "missing"); err != Status(ErrNoEnt) {
		t.Fatalf("%v", err)
	}
	a, err := cl.Getattr(FH("good"))
	if err != nil || a != (Attr{Type: 1, Mode: 0o644, Size: 4096, Mtime: [2]uint32{11, 22}}) {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := cl.Getattr(FH("bad")); err != Status(ErrStale) {
		t.Fatalf("%v", err)
	}
	// Transport errors are returned.
	cl2 := New("127.0.0.1:1")
	cl2.Retries = 0
	if _, err := cl2.Lookup(nil, "x"); err == nil {
		t.Fatal("lookup")
	}
	if _, err := cl2.Getattr(nil); err == nil {
		t.Fatal("getattr")
	}
}

func TestReadFattrShort(t *testing.T) {
	if r := newReader(make([]byte, 83), nil); readFattr(r) != (Attr{}) || r.err == nil {
		t.Fatal("short fattr accepted")
	}
}

func TestSkipPostOpAttrAndWcc(t *testing.T) {
	r := newReader(nil, nil)
	skipPostOpAttr(r)
	if r.err == nil {
		t.Fatal("empty")
	}
	r = newReader(u32(0, 7), nil)
	skipPostOpAttr(r)
	if r.err != nil || r.d.Remaining() != 4 {
		t.Fatalf("absent attr consumed too much: %v %d", r.err, r.d.Remaining())
	}
	r = newReader(cat(u32(1), make([]byte, 83)), nil)
	skipPostOpAttr(r)
	if r.err == nil {
		t.Fatal("short attr")
	}
	r = newReader(cat(u32(1), make([]byte, 24), u32(0), u32(9)), nil)
	skipWcc(r)
	if r.err != nil || r.d.Remaining() != 4 {
		t.Fatalf("wcc: %v %d", r.err, r.d.Remaining())
	}
	r = newReader(cat(u32(0), u32(0), u32(9)), nil)
	skipWcc(r)
	if r.err != nil || r.d.Remaining() != 4 {
		t.Fatalf("empty wcc: %v %d", r.err, r.d.Remaining())
	}
	r = newReader(nil, nil)
	skipWcc(r)
	if r.err == nil {
		t.Fatal("empty")
	}
	r = newReader(cat(u32(1), make([]byte, 23)), nil)
	skipWcc(r)
	if r.err == nil {
		t.Fatal("short pre-op")
	}
}

func TestReaderKeepsTheFirstError(t *testing.T) {
	first := errors.New("first")
	r := newReader(nil, first)
	r.u32()
	r.opaque()
	r.flag()
	r.fixed(4)
	if r.err != first {
		t.Fatalf("%v", r.err)
	}
	r = newReader(u32(1), nil)
	if r.u32() != 1 || r.err != nil {
		t.Fatal("clean read")
	}
	r.u32()
	e1 := r.err
	r.u32()
	if e1 == nil || r.err != e1 {
		t.Fatal("the first decode error must be kept")
	}
}

func TestSattrAndArgs(t *testing.T) {
	m, sz := uint32(0o600), uint64(77)
	e := xdr.NewEncoder(nil)
	putSattr(e, Sattr{})
	if !bytes.Equal(e.Bytes(), u32(0, 0, 0, 0, 0, 0)) {
		t.Fatalf("empty sattr % x", e.Bytes())
	}
	e = xdr.NewEncoder(nil)
	putSattr(e, Sattr{Mode: &m, Size: &sz})
	if !bytes.Equal(e.Bytes(), cat(u32(1, 0o600, 0, 0, 1), u32(0, 77), u32(0, 0))) {
		t.Fatalf("sattr % x", e.Bytes())
	}
	dir := FH("dd")
	a := CreateArgs(dir, "n", true)
	b := CreateArgs(dir, "n", false)
	if bytes.Equal(a, b) || binary.BigEndian.Uint32(a[len(opaque(dir))+len(opaque([]byte("n"))):]) != 1 {
		t.Fatal("create mode")
	}
	if !bytes.Equal(DirOpArgs(dir, "n"), cat(opaque(dir), opaque([]byte("n")))) {
		t.Fatal("DirOpArgs")
	}
	if !bytes.Equal(RenameArgs(dir, "a", FH("ee"), "b"), cat(opaque(dir), opaque([]byte("a")), opaque([]byte("ee")), opaque([]byte("b")))) {
		t.Fatal("RenameArgs")
	}
	if !bytes.Equal(MkdirArgs(dir, "n"), cat(opaque(dir), opaque([]byte("n")), u32(0, 0, 0, 0, 0, 0))) {
		t.Fatal("MkdirArgs")
	}
	if !bytes.Equal(SetattrArgs(dir, Sattr{}), cat(opaque(dir), u32(0, 0, 0, 0, 0, 0), u32(0))) {
		t.Fatal("SetattrArgs")
	}
	w := WriteArgs(dir, 5, FileSync, []byte("xyz"))
	if !bytes.Equal(w, cat(opaque(dir), u32(0, 5, 3, FileSync), opaque([]byte("xyz")))) {
		t.Fatalf("WriteArgs % x", w)
	}
	if !bytes.Equal(SymlinkArgs(dir, "l", "t"), cat(opaque(dir), opaque([]byte("l")), u32(0, 0, 0, 0, 0, 0), opaque([]byte("t")))) {
		t.Fatal("SymlinkArgs")
	}
	if !bytes.Equal(LinkArgs(FH("ff"), dir, "l"), cat(opaque(FH("ff")), opaque(dir), opaque([]byte("l")))) {
		t.Fatal("LinkArgs")
	}
	if !bytes.Equal(MknodFifoArgs(dir, "p"), cat(opaque(dir), opaque([]byte("p")), u32(7), u32(0, 0, 0, 0, 0, 0))) {
		t.Fatal("MknodFifoArgs")
	}
	if StatusOf(u32(17, 1)) != 17 || StatusOf(nil) != 0 {
		t.Fatal("StatusOf")
	}
	if Status(5).Error() != "nfs status 5" {
		t.Fatal("Status.Error")
	}
}

func TestParseCreate(t *testing.T) {
	if fh, err := ParseCreate(cat(u32(0, 1), opaque([]byte("h")))); err != nil || string(fh) != "h" {
		t.Fatalf("%q %v", fh, err)
	}
	if fh, err := ParseCreate(cat(u32(0, 0))); err != nil || fh != nil {
		t.Fatalf("no handle: %q %v", fh, err)
	}
	if _, err := ParseCreate(u32(17)); err != Status(17) {
		t.Fatal(err)
	}
	if _, err := ParseCreate(nil); err == nil {
		t.Fatal("empty")
	}
	if _, err := ParseCreate(cat(u32(0, 1), u32(9))); err == nil {
		t.Fatal("handle cut")
	}
}

func TestParseWrite(t *testing.T) {
	wcc := u32(0, 0)
	verf := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	r, err := ParseWrite(cat(u32(0), wcc, u32(4096, FileSync), verf))
	if err != nil || r.Count != 4096 || r.Committed != FileSync || r.Verf != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = ParseWrite(cat(u32(ErrIO), wcc))
	if err != nil || r.Status != ErrIO || r.Count != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for name, b := range map[string][]byte{
		"empty":        nil,
		"no wcc":       u32(0),
		"no count":     cat(u32(0), wcc),
		"no committed": cat(u32(0), wcc, u32(1)),
		"short verf":   cat(u32(0), wcc, u32(1, 2), verf[:4]),
	} {
		if _, err := ParseWrite(b); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestWriteCommitRead(t *testing.T) {
	verf := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		switch proc {
		case ProcWrite:
			return act{res: cat(u32(0, 0, 0, 3, FileSync), verf)}
		case ProcCommit:
			if bytes.Contains(args, []byte("bad")) {
				return act{res: cat(u32(ErrIO), u32(0, 0))}
			}
			return act{res: cat(u32(0, 0, 0), verf)}
		case ProcRead:
			if bytes.Contains(args, []byte("bad")) {
				return act{res: cat(u32(ErrStale), u32(0))}
			}
			return act{res: cat(u32(0), u32(0), u32(2, 1), opaque([]byte("hi")))}
		}
		return act{close: true}
	})
	cl := fast(t, s)
	r, err := cl.Write(FH("f"), 0, FileSync, []byte("abc"))
	if err != nil || r.Count != 3 || r.Verf != [8]byte{9, 9, 9, 9, 9, 9, 9, 9} {
		t.Fatalf("%+v %v", r, err)
	}
	st, v, err := cl.Commit(FH("f"))
	if err != nil || st != 0 || v != r.Verf {
		t.Fatalf("%d %v %v", st, v, err)
	}
	st, v, err = cl.Commit(FH("bad"))
	if err != nil || st != ErrIO || v != ([8]byte{}) {
		t.Fatalf("failed commit: %d %v %v", st, v, err)
	}
	data, eof, err := cl.Read(FH("f"), 0, 2)
	if err != nil || string(data) != "hi" || !eof {
		t.Fatalf("%q %v %v", data, eof, err)
	}
	if _, _, err := cl.Read(FH("bad"), 0, 2); err != Status(ErrStale) {
		t.Fatal(err)
	}
	dead := New("127.0.0.1:1")
	dead.Retries = 0
	if _, err := dead.Write(nil, 0, 0, nil); err == nil {
		t.Fatal("write")
	}
	if _, _, err := dead.Commit(nil); err == nil {
		t.Fatal("commit")
	}
	if _, _, err := dead.Read(nil, 0, 1); err == nil {
		t.Fatal("read")
	}
}

func TestCommitAndReadShortReplies(t *testing.T) {
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		switch proc {
		case ProcCommit:
			return act{res: nil}
		case ProcRead:
			return act{res: cat(u32(0), u32(1))} // truncated attr
		}
		return act{close: true}
	})
	cl := fast(t, s)
	if _, _, err := cl.Commit(FH("f")); err == nil {
		t.Fatal("empty commit reply")
	}
	if _, _, err := cl.Read(FH("f"), 0, 1); err == nil {
		t.Fatal("truncated read reply")
	}
	s2 := newScript(t, ok(cat(u32(0, 0, 0), []byte{1, 2})))
	if _, _, err := fast(t, s2).Commit(FH("f")); err == nil {
		t.Fatal("short verifier")
	}
}

func TestStatusOnlyOps(t *testing.T) {
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		if bytes.Contains(args, []byte("fail")) {
			return act{res: u32(ErrExist)}
		}
		if bytes.Contains(args, []byte("empty")) {
			return act{res: nil}
		}
		return act{res: cat(u32(0), u32(0, 0))}
	})
	cl := fast(t, s)
	d := FH("dir")
	if err := cl.Remove(d, "x"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Rename(d, "a", d, "b"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Setattr(d, Sattr{}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Remove(d, "fail"); err != Status(ErrExist) {
		t.Fatal(err)
	}
	if err := cl.Rename(d, "fail", d, "b"); err != Status(ErrExist) {
		t.Fatal(err)
	}
	if err := cl.Remove(d, "empty"); err == nil || errors.Is(err, Status(0)) {
		t.Fatalf("a reply without a status must be an error: %v", err)
	}
	if err := statusOnly(newReader(nil, errors.New("x"))); err == nil || err.Error() != "x" {
		t.Fatal("statusOnly must pass the transport error through")
	}
	dead := New("127.0.0.1:1")
	dead.Retries = 0
	for name, err := range map[string]error{
		"remove":  dead.Remove(d, "x"),
		"rename":  dead.Rename(d, "a", d, "b"),
		"setattr": dead.Setattr(d, Sattr{}),
	} {
		if err == nil || !strings.Contains(err.Error(), "no reply after 1 sends") {
			t.Fatalf("%s: the transport error must come back, got %v", name, err)
		}
	}
}

// Every operation hands the TRANSPORT error back, not a decode error about the
// empty body it never received.
func TestTransportErrorsComeBackIntact(t *testing.T) {
	dead := New("127.0.0.1:1")
	dead.Retries = 0
	fh := FH("x")
	_, e1 := dead.Mount("/")
	_, e2 := dead.Lookup(fh, "n")
	_, e3 := dead.Getattr(fh)
	_, e4 := dead.Create(fh, "n", false)
	_, e5 := dead.Mkdir(fh, "n")
	_, e6 := dead.Write(fh, 0, FileSync, nil)
	_, _, e7 := dead.Commit(fh)
	_, _, e8 := dead.Read(fh, 0, 1)
	_, e9 := dead.ReadAll(fh, 1, 1)
	for i, err := range []error{e1, e2, e3, e4, e5, e6, e7, e8, e9} {
		if err == nil || !strings.Contains(err.Error(), "no reply after 1 sends") {
			t.Fatalf("op %d: %v", i+1, err)
		}
	}
}

func TestCreateMkdir(t *testing.T) {
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		if bytes.Contains(args, []byte("dup")) {
			return act{res: u32(ErrExist)}
		}
		return act{res: cat(u32(0, 1), opaque([]byte("new")), u32(0), u32(0, 0))}
	})
	cl := fast(t, s)
	for name, f := range map[string]func(string) (FH, error){
		"create": func(n string) (FH, error) { return cl.Create(FH("d"), n, false) },
		"mkdir":  func(n string) (FH, error) { return cl.Mkdir(FH("d"), n) },
	} {
		if fh, err := f("ok"); err != nil || string(fh) != "new" {
			t.Fatalf("%s: %q %v", name, fh, err)
		}
		if _, err := f("dup"); err != Status(ErrExist) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	dead := New("127.0.0.1:1")
	dead.Retries = 0
	if _, err := dead.Create(nil, "x", false); err == nil {
		t.Fatal("create")
	}
	if _, err := dead.Mkdir(nil, "x"); err == nil {
		t.Fatal("mkdir")
	}
}

func TestReadAll(t *testing.T) {
	content := []byte("0123456789")
	s := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		// args: fh opaque (4+4 "file"), off u64, count u32
		off := binary.BigEndian.Uint64(args[8:])
		cnt := binary.BigEndian.Uint32(args[16:])
		if off >= uint64(len(content)) {
			return act{res: cat(u32(0, 0, 0, 1), opaque(nil))}
		}
		end := min(off+uint64(cnt), uint64(len(content)))
		eof := uint32(0)
		if end == uint64(len(content)) {
			eof = 1
		}
		return act{res: cat(u32(0, 0, uint32(end-off), eof), opaque(content[off:end]))}
	})
	cl := fast(t, s)
	got, err := cl.ReadAll(FH("file"), 10, 4)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("%q %v", got, err)
	}
	// size beyond the file stops at EOF; size 0 reads nothing.
	if got, err := cl.ReadAll(FH("file"), 100, 4); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := cl.ReadAll(FH("file"), 0, 4); err != nil || len(got) != 0 {
		t.Fatalf("%q %v", got, err)
	}
	// An empty non-EOF read does not spin.
	s2 := newScript(t, ok(cat(u32(0, 0, 0, 0), opaque(nil))))
	if got, err := fast(t, s2).ReadAll(FH("file"), 10, 4); err != nil || len(got) != 0 {
		t.Fatalf("%q %v", got, err)
	}
	// An error returns what was read so far.
	s3 := newScript(t, func(n int, xid, proc uint32, args []byte) act {
		if n == 1 {
			return act{res: cat(u32(0, 0, 2, 0), opaque([]byte("ab")))}
		}
		return act{res: cat(u32(ErrIO), u32(0))}
	})
	got, err = fast(t, s3).ReadAll(FH("file"), 10, 2)
	if err != Status(ErrIO) || string(got) != "ab" {
		t.Fatalf("%q %v", got, err)
	}
}
