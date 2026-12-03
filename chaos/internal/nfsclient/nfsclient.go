// Package nfsclient is a minimal NFSv3-over-TCP client for the chaos harness.
//
// It is deliberately not a good client. It never retries behind the caller's
// back, it lets the caller pick the xid and resend a CALL byte for byte (a
// retransmit), and it can send a record as several fragments, so the harness
// can drive exactly the protocol corner it wants to test. Replies whose xid is
// not the one awaited are discarded (they are late duplicates).
package nfsclient

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/go-filesystems/nfs/xdr"
)

// Program numbers and procedures (RFC 1813, Appendix I).
const (
	ProgNFS   = 100003
	ProgMount = 100005

	ProcGetattr = 1
	ProcSetattr = 2
	ProcLookup  = 3
	ProcRead    = 6
	ProcWrite   = 7
	ProcCreate  = 8
	ProcMkdir   = 9
	ProcSymlink = 10
	ProcMknod   = 11
	ProcRemove  = 12
	ProcRmdir   = 13
	ProcRename  = 14
	ProcLink    = 15
	ProcCommit  = 21

	MountMnt = 1
)

// NFS status codes used by the harness.
const (
	OK          = 0
	ErrPerm     = 1
	ErrNoEnt    = 2
	ErrIO       = 5
	ErrExist    = 17
	ErrNotEmpty = 66
	ErrStale    = 70
	ErrBadHdl   = 10001
)

// Stable modes of WRITE.
const (
	Unstable = 0
	DataSync = 1
	FileSync = 2
)

// MaxRecord bounds a reply the client will accept.
const MaxRecord = 16 << 20

var xidCounter atomic.Uint32

// NextXID returns a process-unique xid.
func NextXID() uint32 { return xidCounter.Add(1) + 0x1000 }

// reader decodes XDR with a sticky error: after the first failure every read
// returns zero and the first error is kept. A reply is decoded straight
// through and the error is looked at once, at the end.
type reader struct {
	d   *xdr.Decoder
	err error
}

// newReader starts with err already set (a transport error, say), so that it
// is the error reported whatever the empty body would say.
func newReader(b []byte, err error) *reader { return &reader{d: xdr.NewDecoder(b), err: err} }

func (r *reader) fail(err error) { r.err = cmp.Or(r.err, err) }

func (r *reader) u32() uint32 {
	v, err := r.d.Uint32()
	r.fail(err)
	return v
}

func (r *reader) flag() bool {
	v, err := r.d.Bool()
	r.fail(err)
	return v
}

func (r *reader) opaque() []byte {
	v, err := r.d.Opaque()
	r.fail(err)
	return append([]byte(nil), v...)
}

func (r *reader) fixed(n int) []byte {
	v, err := r.d.Fixed(n)
	r.fail(err)
	return v
}

// Conn is one TCP connection.
type Conn struct {
	c       net.Conn
	Timeout time.Duration
	// midRecord is set when the last ReadRecord failed after consuming part of
	// a record, so the stream is no longer on a record boundary.
	midRecord bool
}

// Dial connects to addr.
func Dial(addr string) (*Conn, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	return &Conn{c: c, Timeout: 3 * time.Second}, err
}

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

// Raw exposes the socket (for tests that write records by hand).
func (c *Conn) Raw() net.Conn { return c.c }

// BuildCall encodes an RPC CALL message (AUTH_NONE) without record marking.
func BuildCall(xid, prog, vers, proc uint32, args []byte) []byte {
	e := xdr.NewEncoder(make([]byte, 0, 40+len(args)))
	e.Uint32(xid)
	e.Uint32(0) // CALL
	e.Uint32(2) // rpcvers
	e.Uint32(prog)
	e.Uint32(vers)
	e.Uint32(proc)
	e.Uint32(0) // cred flavor AUTH_NONE
	e.Uint32(0)
	e.Uint32(0) // verf
	e.Uint32(0)
	b := e.Bytes()
	return append(b, args...)
}

// Frame adds a single last-fragment record mark.
func Frame(msg []byte) []byte {
	b := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(b, 0x8000_0000|uint32(len(msg)))
	copy(b[4:], msg)
	return b
}

// FrameSplit encodes msg as fragments of at most chunk bytes each (RFC 5531
// §11), the last one carrying the last-fragment bit.
func FrameSplit(msg []byte, chunk int) []byte {
	chunk = max(chunk, 1)
	var out []byte
	for last := false; !last; {
		n := min(chunk, len(msg))
		last = n == len(msg)
		v := uint32(n)
		if last {
			v |= 0x8000_0000
		}
		out = binary.BigEndian.AppendUint32(out, v)
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

// SendRaw writes already-framed bytes.
func (c *Conn) SendRaw(b []byte) error {
	_ = c.c.SetWriteDeadline(time.Now().Add(c.Timeout))
	_, err := c.c.Write(b)
	return err
}

// SendCall frames and sends a CALL with the given xid.
func (c *Conn) SendCall(xid, prog, vers, proc uint32, args []byte) error {
	return c.SendRaw(Frame(BuildCall(xid, prog, vers, proc, args)))
}

// ReadRecord reads one reassembled record.
func (c *Conn) ReadRecord() ([]byte, error) {
	_ = c.c.SetReadDeadline(time.Now().Add(c.Timeout))
	var (
		out   []byte
		final bool
		err   error
	)
	cr := &countReader{r: c.c}
	for !final && err == nil {
		out, final, err = readFragment(cr, out)
	}
	if err != nil {
		// Bytes of a record were consumed and the rest is still owed: the
		// stream no longer sits on a record boundary.
		c.midRecord = cr.n > 0
		return nil, err
	}
	return out, nil
}

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// readFragment appends one fragment to out and reports whether it was the last.
func readFragment(r io.Reader, out []byte) ([]byte, bool, error) {
	var h [4]byte
	_, herr := io.ReadFull(r, h[:])
	v := binary.BigEndian.Uint32(h[:])
	if herr != nil {
		v = 0 // no fragment: read nothing more, report the error
	}
	n := int(v &^ 0x8000_0000)
	if n > MaxRecord-len(out) { // not len(out)+n: that can overflow a 32-bit int
		return nil, false, errors.New("nfsclient: reply too large")
	}
	off := len(out)
	out = append(out, make([]byte, n)...)
	_, berr := io.ReadFull(r, out[off:])
	return out, v&0x8000_0000 != 0, cmp.Or(herr, berr)
}

// parseReply decodes one record (or the error that replaced it). done is false
// only for a well-formed reply to another xid, a late duplicate to be skipped.
func parseReply(rec []byte, rerr error, xid uint32) (res []byte, done bool, err error) {
	r := newReader(rec, rerr)
	if x := r.u32(); r.err == nil && x != xid {
		return nil, false, nil
	}
	mt, rs := r.u32(), r.u32()
	if r.err == nil && (mt != 1 || rs != 0) {
		return nil, true, fmt.Errorf("nfsclient: rpc denied (type %d, reply_stat %d)", mt, rs)
	}
	r.u32() // verf flavor
	r.opaque()
	as := r.u32()
	if r.err != nil {
		return nil, true, r.err
	}
	if as != 0 {
		return nil, true, fmt.Errorf("nfsclient: accept_stat %d", as)
	}
	return rec[len(rec)-r.d.Remaining():], true, nil
}

// AwaitReply reads records until one carries xid and returns its result bytes
// (after the accepted-reply header). A non-SUCCESS accept status is an error.
func (c *Conn) AwaitReply(xid uint32) ([]byte, error) {
	var (
		res  []byte
		done bool
		err  error
	)
	for !done {
		rec, rerr := c.ReadRecord()
		res, done, err = parseReply(rec, rerr, xid)
	}
	return res, err
}

// Client is a retrying NFSv3 client: when a call times out or its connection
// breaks it redials and sends the SAME xid again, like a kernel client.
type Client struct {
	Addr    string
	Retries int
	Timeout time.Duration
	conn    *Conn
}

// New returns a client for addr.
func New(addr string) *Client {
	return &Client{Addr: addr, Retries: 12, Timeout: 700 * time.Millisecond}
}

// Close closes the connection.
func (cl *Client) Close() {
	if cl.conn != nil {
		cl.conn.Close()
		cl.conn = nil
	}
}

// Reset drops the current connection (the next call redials).
func (cl *Client) Reset() { cl.Close() }

// Do issues one call with retransmission of the same xid. It returns the xid
// used, the number of transmissions, and the result bytes.
func (cl *Client) Do(prog, vers, proc uint32, args []byte) (xid uint32, sends int, res []byte, err error) {
	xid = NextXID()
	res, sends, err = cl.DoXID(xid, prog, vers, proc, args)
	return
}

// DoXID is Do with a caller-chosen xid.
func (cl *Client) DoXID(xid, prog, vers, proc uint32, args []byte) ([]byte, int, error) {
	var last error
	for i := 0; i <= cl.Retries; i++ {
		if cl.conn == nil {
			c, err := Dial(cl.Addr)
			if err != nil {
				last = err
				time.Sleep(20 * time.Millisecond)
				continue
			}
			c.Timeout = cl.Timeout
			cl.conn = c
		}
		if err := cl.conn.SendCall(xid, prog, vers, proc, args); err != nil {
			last = err
			cl.Reset()
			continue
		}
		res, err := cl.conn.AwaitReply(xid)
		if err == nil {
			return res, i + 1, nil
		}
		last = err
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && !cl.conn.midRecord {
			// keep the connection: the reply may just be late; resend anyway.
			// A timeout in the middle of a record leaves the stream misaligned,
			// so that one drops the connection (below).
			continue
		}
		cl.Reset()
	}
	return nil, cl.Retries + 1, fmt.Errorf("nfsclient: no reply after %d sends: %w", cl.Retries+1, last)
}

// call is Do for the NFS program, returning a reader over the result whose
// error is already the transport error when the call failed.
func (cl *Client) call(prog, proc uint32, args []byte) *reader {
	_, _, res, err := cl.Do(prog, 3, proc, args)
	return newReader(res, err)
}

// FH is an NFS file handle.
type FH []byte

func putFH(e *xdr.Encoder, fh FH) { e.Opaque(fh) }

// Mount returns the root handle of export path.
func (cl *Client) Mount(path string) (FH, error) {
	e := xdr.NewEncoder(nil)
	e.String(path)
	r := cl.call(ProgMount, MountMnt, e.Bytes())
	if st := r.u32(); st != 0 {
		return nil, fmt.Errorf("mount: status %d", st)
	}
	fh := r.opaque()
	return fh, r.err
}

// skipPostOpAttr skips an optional fattr3.
func skipPostOpAttr(r *reader) {
	if r.flag() {
		r.fixed(84)
	}
}

// skipWcc skips a wcc_data.
func skipWcc(r *reader) {
	if r.flag() {
		r.fixed(24)
	}
	skipPostOpAttr(r)
}

// Attr is the part of fattr3 the harness checks.
type Attr struct {
	Type  uint32
	Mode  uint32
	Size  uint64
	Mtime [2]uint32
}

func readFattr(r *reader) Attr {
	b := make([]byte, 84) // stays zero when the reply is short
	copy(b, r.fixed(84))
	return Attr{
		Type: binary.BigEndian.Uint32(b[0:]),
		Mode: binary.BigEndian.Uint32(b[4:]),
		Size: binary.BigEndian.Uint64(b[20:]),
		Mtime: [2]uint32{binary.BigEndian.Uint32(b[64:]),
			binary.BigEndian.Uint32(b[68:])},
	}
}

// Sattr selects the attributes to set.
type Sattr struct {
	Mode *uint32
	Size *uint64
}

func putSattr(e *xdr.Encoder, s Sattr) {
	e.Bool(s.Mode != nil)
	if s.Mode != nil {
		e.Uint32(*s.Mode)
	}
	e.Bool(false) // uid
	e.Bool(false) // gid
	e.Bool(s.Size != nil)
	if s.Size != nil {
		e.Uint64(*s.Size)
	}
	e.Uint32(0) // atime: don't change
	e.Uint32(0) // mtime: don't change
}

// Status is returned by operations whose only result is a status.
type Status uint32

func (s Status) Error() string { return fmt.Sprintf("nfs status %d", uint32(s)) }

// statusOnly turns the reply of an operation whose result is a status into an
// error: nil for OK, a Status for an NFS error, the transport or decode error
// otherwise.
func statusOnly(r *reader) error {
	if st := r.u32(); st != 0 {
		return Status(st)
	}
	return r.err
}

// Lookup resolves name in dir.
func (cl *Client) Lookup(dir FH, name string) (FH, error) {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	r := cl.call(ProgNFS, ProcLookup, e.Bytes())
	if st := r.u32(); st != 0 {
		return nil, Status(st)
	}
	fh := r.opaque()
	return fh, r.err
}

// Getattr returns the attributes of fh.
func (cl *Client) Getattr(fh FH) (Attr, error) {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	r := cl.call(ProgNFS, ProcGetattr, e.Bytes())
	if st := r.u32(); st != 0 {
		return Attr{}, Status(st)
	}
	a := readFattr(r)
	return a, r.err
}

// CreateArgs encodes CREATE (UNCHECKED when guarded is false).
func CreateArgs(dir FH, name string, guarded bool) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	if guarded {
		e.Uint32(1)
	} else {
		e.Uint32(0)
	}
	putSattr(e, Sattr{})
	return e.Bytes()
}

// ParseCreate decodes a CREATE/MKDIR reply into the new handle.
func ParseCreate(res []byte) (FH, error) { return parseCreateFrom(newReader(res, nil)) }

// Create makes a regular file.
func (cl *Client) Create(dir FH, name string, guarded bool) (FH, error) {
	r := cl.call(ProgNFS, ProcCreate, CreateArgs(dir, name, guarded))
	return parseCreateFrom(r)
}

func parseCreateFrom(r *reader) (FH, error) {
	if st := r.u32(); st != 0 {
		return nil, Status(st)
	}
	if !r.flag() {
		return nil, r.err
	}
	fh := r.opaque()
	return fh, r.err
}

// MkdirArgs encodes MKDIR.
func MkdirArgs(dir FH, name string) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	putSattr(e, Sattr{})
	return e.Bytes()
}

// Mkdir makes a directory.
func (cl *Client) Mkdir(dir FH, name string) (FH, error) {
	return parseCreateFrom(cl.call(ProgNFS, ProcMkdir, MkdirArgs(dir, name)))
}

// DirOpArgs encodes the (dir, name) arguments of REMOVE and RMDIR.
func DirOpArgs(dir FH, name string) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	return e.Bytes()
}

// Remove unlinks name.
func (cl *Client) Remove(dir FH, name string) error {
	return statusOnly(cl.call(ProgNFS, ProcRemove, DirOpArgs(dir, name)))
}

// RenameArgs encodes RENAME.
func RenameArgs(fromDir FH, from string, toDir FH, to string) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, fromDir)
	e.String(from)
	putFH(e, toDir)
	e.String(to)
	return e.Bytes()
}

// Rename renames.
func (cl *Client) Rename(fromDir FH, from string, toDir FH, to string) error {
	return statusOnly(cl.call(ProgNFS, ProcRename, RenameArgs(fromDir, from, toDir, to)))
}

// SetattrArgs encodes SETATTR without a guard.
func SetattrArgs(fh FH, s Sattr) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	putSattr(e, s)
	e.Bool(false)
	return e.Bytes()
}

// Setattr sets attributes.
func (cl *Client) Setattr(fh FH, s Sattr) error {
	return statusOnly(cl.call(ProgNFS, ProcSetattr, SetattrArgs(fh, s)))
}

// WriteArgs encodes WRITE.
func WriteArgs(fh FH, off uint64, stable uint32, data []byte) []byte {
	e := xdr.NewEncoder(make([]byte, 0, 64+len(data)))
	putFH(e, fh)
	e.Uint64(off)
	e.Uint32(uint32(len(data)))
	e.Uint32(stable)
	e.Opaque(data)
	return e.Bytes()
}

// WriteResult is the decoded reply of WRITE.
type WriteResult struct {
	Status    uint32
	Count     uint32
	Committed uint32
	Verf      [8]byte
}

func parseWriteFrom(r *reader) (WriteResult, error) {
	var w WriteResult
	w.Status = r.u32()
	skipWcc(r)
	if w.Status != 0 {
		return w, r.err
	}
	w.Count = r.u32()
	w.Committed = r.u32()
	copy(w.Verf[:], r.fixed(8))
	return w, r.err
}

// ParseWrite decodes a WRITE reply.
func ParseWrite(res []byte) (WriteResult, error) { return parseWriteFrom(newReader(res, nil)) }

// Write sends one WRITE.
func (cl *Client) Write(fh FH, off uint64, stable uint32, data []byte) (WriteResult, error) {
	return parseWriteFrom(cl.call(ProgNFS, ProcWrite, WriteArgs(fh, off, stable, data)))
}

// Commit sends COMMIT for the whole file and returns the write verifier.
func (cl *Client) Commit(fh FH) (status uint32, verf [8]byte, err error) {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	e.Uint64(0)
	e.Uint32(0)
	r := cl.call(ProgNFS, ProcCommit, e.Bytes())
	status = r.u32()
	skipWcc(r)
	if status != 0 {
		return status, verf, r.err
	}
	copy(verf[:], r.fixed(8))
	return status, verf, r.err
}

// Read reads count bytes at off.
func (cl *Client) Read(fh FH, off uint64, count uint32) ([]byte, bool, error) {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	e.Uint64(off)
	e.Uint32(count)
	r := cl.call(ProgNFS, ProcRead, e.Bytes())
	st := r.u32()
	skipPostOpAttr(r)
	if st != 0 {
		return nil, false, cmp.Or(r.err, error(Status(st)))
	}
	r.u32() // count
	eof := r.flag()
	data := r.opaque()
	return data, eof, r.err
}

// ReadAll reads size bytes from the start in chunks of at most chunk.
func (cl *Client) ReadAll(fh FH, size uint64, chunk uint32) ([]byte, error) {
	var out []byte
	for uint64(len(out)) < size {
		want := min(uint64(chunk), size-uint64(len(out)))
		b, eof, err := cl.Read(fh, uint64(len(out)), uint32(want))
		if err != nil {
			return out, err
		}
		out = append(out, b...)
		if eof || len(b) == 0 {
			break
		}
	}
	return out, nil
}
