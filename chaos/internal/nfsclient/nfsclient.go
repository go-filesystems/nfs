// Package nfsclient is a minimal NFSv3-over-TCP client for the chaos harness.
//
// It is deliberately not a good client. It never retries behind the caller's
// back, it lets the caller pick the xid and resend a CALL byte for byte (a
// retransmit), and it can send a record as several fragments, so the harness
// can drive exactly the protocol corner it wants to test. Replies whose xid is
// not the one awaited are discarded (they are late duplicates).
package nfsclient

import (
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

// Conn is one TCP connection.
type Conn struct {
	c       net.Conn
	Timeout time.Duration
}

// Dial connects to addr.
func Dial(addr string) (*Conn, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return &Conn{c: c, Timeout: 3 * time.Second}, nil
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
	if chunk < 1 {
		chunk = 1
	}
	var out []byte
	for {
		n := min(chunk, len(msg))
		v := uint32(n)
		if n == len(msg) {
			v |= 0x8000_0000
		}
		out = binary.BigEndian.AppendUint32(out, v)
		out = append(out, msg[:n]...)
		msg = msg[n:]
		if v&0x8000_0000 != 0 {
			return out
		}
	}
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
	var out []byte
	for {
		var h [4]byte
		if _, err := io.ReadFull(c.c, h[:]); err != nil {
			return nil, err
		}
		v := binary.BigEndian.Uint32(h[:])
		n := int(v &^ 0x8000_0000)
		if len(out)+n > MaxRecord {
			return nil, errors.New("nfsclient: reply too large")
		}
		off := len(out)
		out = append(out, make([]byte, n)...)
		if _, err := io.ReadFull(c.c, out[off:]); err != nil {
			return nil, err
		}
		if v&0x8000_0000 != 0 {
			return out, nil
		}
	}
}

// AwaitReply reads records until one carries xid and returns its result bytes
// (after the accepted-reply header). A non-SUCCESS accept status is an error.
func (c *Conn) AwaitReply(xid uint32) ([]byte, error) {
	for {
		rec, err := c.ReadRecord()
		if err != nil {
			return nil, err
		}
		d := xdr.NewDecoder(rec)
		x, err := d.Uint32()
		if err != nil {
			return nil, err
		}
		if x != xid {
			continue // a late duplicate of an earlier call
		}
		mt, _ := d.Uint32()
		rs, _ := d.Uint32()
		if mt != 1 || rs != 0 {
			return nil, fmt.Errorf("nfsclient: rpc denied (type %d, reply_stat %d)", mt, rs)
		}
		_, _ = d.Uint32() // verf flavor
		if _, err := d.Opaque(); err != nil {
			return nil, err
		}
		as, err := d.Uint32()
		if err != nil {
			return nil, err
		}
		if as != 0 {
			return nil, fmt.Errorf("nfsclient: accept_stat %d", as)
		}
		return rec[len(rec)-d.Remaining():], nil
	}
}

// Call sends one CALL with a fresh xid and waits for its reply.
func (c *Conn) Call(prog, vers, proc uint32, args []byte) (uint32, []byte, error) {
	xid := NextXID()
	if err := c.SendCall(xid, prog, vers, proc, args); err != nil {
		return xid, nil, err
	}
	res, err := c.AwaitReply(xid)
	return xid, res, err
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
		if errors.As(err, &ne) && ne.Timeout() {
			// keep the connection: the reply may just be late; resend anyway
			continue
		}
		cl.Reset()
	}
	return nil, cl.Retries + 1, fmt.Errorf("nfsclient: no reply after %d sends: %w", cl.Retries+1, last)
}

// FH is an NFS file handle.
type FH []byte

func putFH(e *xdr.Encoder, fh FH) { e.Opaque(fh) }

// Mount returns the root handle of export path.
func (cl *Client) Mount(path string) (FH, error) {
	e := xdr.NewEncoder(nil)
	e.String(path)
	_, _, res, err := cl.Do(ProgMount, 3, MountMnt, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := xdr.NewDecoder(res)
	st, _ := d.Uint32()
	if st != 0 {
		return nil, fmt.Errorf("mount: status %d", st)
	}
	fh, err := d.Opaque()
	return FH(append([]byte(nil), fh...)), err
}

func skipPostOpAttr(d *xdr.Decoder) error {
	has, err := d.Bool()
	if err != nil || !has {
		return err
	}
	_, err = d.Fixed(84)
	return err
}

func skipWcc(d *xdr.Decoder) error {
	has, err := d.Bool()
	if err != nil {
		return err
	}
	if has {
		if _, err := d.Fixed(24); err != nil {
			return err
		}
	}
	return skipPostOpAttr(d)
}

// Attr is the part of fattr3 the harness checks.
type Attr struct {
	Type  uint32
	Mode  uint32
	Size  uint64
	Mtime [2]uint32
}

func readFattr(d *xdr.Decoder) (Attr, error) {
	b, err := d.Fixed(84)
	if err != nil {
		return Attr{}, err
	}
	return Attr{
		Type: binary.BigEndian.Uint32(b[0:]),
		Mode: binary.BigEndian.Uint32(b[4:]),
		Size: binary.BigEndian.Uint64(b[20:]),
		Mtime: [2]uint32{binary.BigEndian.Uint32(b[64:]),
			binary.BigEndian.Uint32(b[68:])},
	}, nil
}

// Sattr selects the attributes to set.
type Sattr struct {
	Mode *uint32
	Size *uint64
}

func putSattr(e *xdr.Encoder, s Sattr) {
	if s.Mode != nil {
		e.Bool(true)
		e.Uint32(*s.Mode)
	} else {
		e.Bool(false)
	}
	e.Bool(false) // uid
	e.Bool(false) // gid
	if s.Size != nil {
		e.Bool(true)
		e.Uint64(*s.Size)
	} else {
		e.Bool(false)
	}
	e.Uint32(0) // atime: don't change
	e.Uint32(0) // mtime: don't change
}

// Status is returned by operations whose only result is a status.
type Status uint32

func (s Status) Error() string { return fmt.Sprintf("nfs status %d", uint32(s)) }

func statusOnly(res []byte, err error) error {
	if err != nil {
		return err
	}
	d := xdr.NewDecoder(res)
	st, err := d.Uint32()
	if err != nil {
		return err
	}
	if st != 0 {
		return Status(st)
	}
	return nil
}

// Lookup resolves name in dir.
func (cl *Client) Lookup(dir FH, name string) (FH, error) {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	_, _, res, err := cl.Do(ProgNFS, 3, ProcLookup, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := xdr.NewDecoder(res)
	st, _ := d.Uint32()
	if st != 0 {
		return nil, Status(st)
	}
	fh, err := d.Opaque()
	return FH(append([]byte(nil), fh...)), err
}

// Getattr returns the attributes of fh.
func (cl *Client) Getattr(fh FH) (Attr, error) {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	_, _, res, err := cl.Do(ProgNFS, 3, ProcGetattr, e.Bytes())
	if err != nil {
		return Attr{}, err
	}
	d := xdr.NewDecoder(res)
	st, _ := d.Uint32()
	if st != 0 {
		return Attr{}, Status(st)
	}
	return readFattr(d)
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
func ParseCreate(res []byte) (FH, error) {
	d := xdr.NewDecoder(res)
	st, err := d.Uint32()
	if err != nil {
		return nil, err
	}
	if st != 0 {
		return nil, Status(st)
	}
	has, _ := d.Bool()
	if !has {
		return nil, nil
	}
	fh, err := d.Opaque()
	return FH(append([]byte(nil), fh...)), err
}

// Create makes a regular file.
func (cl *Client) Create(dir FH, name string, guarded bool) (FH, error) {
	_, _, res, err := cl.Do(ProgNFS, 3, ProcCreate, CreateArgs(dir, name, guarded))
	if err != nil {
		return nil, err
	}
	return ParseCreate(res)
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
	_, _, res, err := cl.Do(ProgNFS, 3, ProcMkdir, MkdirArgs(dir, name))
	if err != nil {
		return nil, err
	}
	return ParseCreate(res)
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
	_, _, res, err := cl.Do(ProgNFS, 3, ProcRemove, DirOpArgs(dir, name))
	return statusOnly(res, err)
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
	_, _, res, err := cl.Do(ProgNFS, 3, ProcRename, RenameArgs(fromDir, from, toDir, to))
	return statusOnly(res, err)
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
	_, _, res, err := cl.Do(ProgNFS, 3, ProcSetattr, SetattrArgs(fh, s))
	return statusOnly(res, err)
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

// ParseWrite decodes a WRITE reply.
func ParseWrite(res []byte) (WriteResult, error) {
	d := xdr.NewDecoder(res)
	var r WriteResult
	var err error
	if r.Status, err = d.Uint32(); err != nil {
		return r, err
	}
	if err = skipWcc(d); err != nil {
		return r, err
	}
	if r.Status != 0 {
		return r, nil
	}
	if r.Count, err = d.Uint32(); err != nil {
		return r, err
	}
	if r.Committed, err = d.Uint32(); err != nil {
		return r, err
	}
	v, err := d.Fixed(8)
	copy(r.Verf[:], v)
	return r, err
}

// Write sends one WRITE.
func (cl *Client) Write(fh FH, off uint64, stable uint32, data []byte) (WriteResult, error) {
	_, _, res, err := cl.Do(ProgNFS, 3, ProcWrite, WriteArgs(fh, off, stable, data))
	if err != nil {
		return WriteResult{}, err
	}
	return ParseWrite(res)
}

// Commit sends COMMIT for the whole file and returns the write verifier.
func (cl *Client) Commit(fh FH) (status uint32, verf [8]byte, err error) {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	e.Uint64(0)
	e.Uint32(0)
	_, _, res, err := cl.Do(ProgNFS, 3, ProcCommit, e.Bytes())
	if err != nil {
		return 0, verf, err
	}
	d := xdr.NewDecoder(res)
	if status, err = d.Uint32(); err != nil {
		return
	}
	if err = skipWcc(d); err != nil || status != 0 {
		return
	}
	v, err := d.Fixed(8)
	copy(verf[:], v)
	return
}

// Read reads count bytes at off.
func (cl *Client) Read(fh FH, off uint64, count uint32) ([]byte, bool, error) {
	e := xdr.NewEncoder(nil)
	putFH(e, fh)
	e.Uint64(off)
	e.Uint32(count)
	_, _, res, err := cl.Do(ProgNFS, 3, ProcRead, e.Bytes())
	if err != nil {
		return nil, false, err
	}
	d := xdr.NewDecoder(res)
	st, _ := d.Uint32()
	if err := skipPostOpAttr(d); err != nil {
		return nil, false, err
	}
	if st != 0 {
		return nil, false, Status(st)
	}
	_, _ = d.Uint32() // count
	eof, _ := d.Bool()
	data, err := d.Opaque()
	return append([]byte(nil), data...), eof, err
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
