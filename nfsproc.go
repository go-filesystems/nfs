package nfs

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	"strconv"

	"github.com/go-filesystems/inflight"
	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// Transfer sizes advertised by FSINFO and enforced by READ/WRITE.
//
// 1 MiB is what the Linux client asks for by default (rsize=wsize=1048576)
// and its ceiling: a smaller rtmax turns one client read into several round
// trips, and on a fast link the round trips are the cost. They are held under
// the RPC layer's 2 MiB record ceiling with room to spare, so a client that
// honours FSINFO can never build a request the server will refuse to read —
// which would otherwise show up as a mount that works until the first large
// file.
const (
	readMax  = 1 << 20 // 1 MiB
	writeMax = 1 << 20
	dirPref  = 1 << 15 // 32 KiB, the preferred READDIR reply size
)

// readRange is what a READ touches, read from a copy of its arguments
// (fhandle3, offset, count): the handle names the file, so two handles to one
// file order together.
func readRange(args xdr.Decoder) (inflight.Span, bool) {
	h, err := args.Opaque()
	if err != nil {
		return inflight.Span{}, false
	}
	off, err := args.Uint64()
	if err != nil {
		return inflight.Span{}, false
	}
	count, err := args.Uint32()
	if err != nil {
		return inflight.Span{}, false
	}
	return inflight.ReadRange(string(h), off, uint64(min(count, readMax))), true
}

// nfsProgram builds the NFSv3 program table.
func (s *Server) nfsProgram() *rpc.Program {
	// A procedure resolves its handle to a path BEFORE it takes the filesystem
	// lock, so a RENAME on another connection that ran in between would leave
	// it holding the old path of an object that is still alive, and it would
	// answer NFS3ERR_STALE for it. Every procedure therefore runs under the
	// shared side of renameMu, from handle resolution to its reply, and RENAME
	// under the exclusive side: a procedure either finishes before the RENAME
	// starts or resolves after it ends. The order is renameMu, then fsmu, then
	// the handle table, then the generation table; nothing takes renameMu while
	// holding another.
	shared := func(p rpc.Proc) rpc.Proc {
		p = s.jukeboxBounded(s.releasing(p))
		return func(c *rpc.Call) rpc.Status {
			s.renameMu.RLock()
			defer s.renameMu.RUnlock()
			return p(c)
		}
	}
	exclusive := func(p rpc.Proc) rpc.Proc {
		p = s.jukeboxBounded(s.releasing(p))
		return func(c *rpc.Call) rpc.Status {
			s.renameMu.Lock()
			defer s.renameMu.Unlock()
			return p(c)
		}
	}
	return &rpc.Program{
		Prog: ProgramNFS,
		Vers: VersionNFS,
		Procs: map[uint32]rpc.Proc{
			procNull:        func(*rpc.Call) rpc.Status { return rpc.StatusSuccess },
			procGetAttr:     shared(s.procGetAttr),
			procSetAttr:     shared(s.procSetAttr),
			procLookup:      shared(s.procLookup),
			procAccess:      shared(s.procAccess),
			procReadlink:    shared(s.procReadlink),
			procRead:        shared(s.procRead),
			procWrite:       shared(s.procWrite),
			procCreate:      shared(s.procCreate),
			procMkdir:       shared(s.procMkdir),
			procSymlink:     shared(s.procSymlink),
			procMknod:       shared(s.procMknod),
			procRemove:      shared(s.procRemove),
			procRmdir:       shared(s.procRmdir),
			procRename:      exclusive(s.procRename),
			procLink:        shared(s.procLink),
			procReaddir:     shared(s.procReaddir),
			procReaddirPlus: shared(s.procReaddirPlus),
			procFsstat:      shared(s.procFsstat),
			procFsinfo:      shared(s.procFsinfo),
			procPathconf:    shared(s.procPathconf),
			procCommit:      shared(s.procCommit),
		},
		// READ runs beside other READs (and beside nothing that writes the
		// same bytes). Every other procedure is answered alone, after
		// everything before it: a WRITE opens its own File each time, and the
		// driver contract covers concurrent WriteAt only on one File.
		Ranges: map[uint32]func(xdr.Decoder) (inflight.Span, bool){
			procRead: readRange,
		},
		// The procedures a retransmission must not run twice (RFC 1813
		// §4.5, the duplicate request cache): run again, they answer an error
		// the first copy did not (CREATE EXCL, REMOVE, RENAME...) or undo a
		// later call (SETATTR, WRITE).
		Cached: map[uint32]bool{
			procSetAttr: true, procWrite: true, procCreate: true,
			procMkdir: true, procSymlink: true, procMknod: true,
			procRemove: true, procRmdir: true, procRename: true,
			procLink: true,
		},
		// A retransmission is answered from the cache without running the
		// procedure, so the export gates the procedure would judge are
		// judged first: AllowCall is called on EVERY operation, a replayed
		// answer included.
		Admit: s.admitCached,
		// NFS3ERR_JUKEBOX asks the client to send the call again later, and
		// the Linux client does so with the SAME xid (nfs3_async_handle_jukebox
		// restarts the rpc_rqst it holds): a kept JUKEBOX would be replayed to
		// every retry, the procedure would never run again, and the window that
		// turns a lasting JUKEBOX into IO (transient.go) would never close.
		Keep: keepAnswer,
	}
}

// keepAnswer is the NFS program's [rpc.Program.Keep]: every answer but
// NFS3ERR_JUKEBOX. Every NFSv3 result begins with its nfsstat3.
func keepAnswer(body []byte) bool {
	return len(body) < 4 || Status(binary.BigEndian.Uint32(body)) != StatusJukebox
}

// admitCached is the NFS program's [rpc.Program.Admit]: whether the caller may
// change the export of every handle a cached call names (a RENAME names two
// directories, a LINK a file and a directory). A call it refuses runs
// uncached, and the procedure answers it its own refusal (ACCES, ROFS) or,
// for a handle that does not resolve, its own BADHANDLE or STALE.
func (s *Server) admitCached(c *rpc.Call) bool {
	if !s.mayWriteHandle(c) {
		return false
	}
	switch c.Proc {
	case procRename:
		_, err := c.Args.String()
		return err == nil && s.mayWriteHandle(c)
	case procLink:
		return s.mayWriteHandle(c)
	}
	return true
}

// mayWriteHandle decodes the next handle of c's arguments and reports
// whether the caller may change the export it names.
func (s *Server) mayWriteHandle(c *rpc.Call) bool {
	h, err := c.Args.Opaque()
	k, _, stale, ok := s.handles.Resolve(h)
	e := s.exportByID(k.export)
	return err == nil && (ok || stale) && e != nil && s.mayWrite(c, e)
}

// jukeboxBounded wraps a procedure so that NFS3ERR_JUKEBOX leaves the server
// only through [transients.bound], keyed by the file handle the call began
// with. ⛔ Every NFSv3 procedure is registered through it (see nfsProgram), so a
// path that answers JUKEBOX from a READ, a WRITE, a CREATE or anything else
// that lacks a window of its own still turns into NFS3ERR_IO once the handle
// has failed for [transientWindow]; the reply body is the same for every
// failure status, so only the leading status word is rewritten.
func (s *Server) jukeboxBounded(p rpc.Proc) rpc.Proc {
	return func(c *rpc.Call) rpc.Status {
		args := *c.Args // a copy: the procedure consumes the original
		mark := c.Res.Len()
		rs := p(c)
		if rs != rpc.StatusSuccess || c.Res.Len() < mark+4 {
			return rs
		}
		st := Status(binary.BigEndian.Uint32(c.Res.Bytes()[mark:]))
		// IO is not a verdict on the run: it may be the bound's own answer to
		// it. JUKEBOX continues the run; any other status is a definite answer.
		// An answer about the CALLER (the export gate's ACCES, a read-only
		// export's ROFS, PERM) says nothing about the object and is not shared by
		// the other callers of the same handle: it must not clear the window an
		// accepted caller is counting down, so it is left alone.
		if callerRefusal(st) {
			return rs
		}
		// ⛔ A definite answer ends a run only if the procedure REACHED the
		// object (c.Reached, set by attrOfC after every check made from the
		// arguments alone). An INVAL for an oversized WRITE, a bad name, a
		// forged second handle or an XDEV is the same for any object: a caller
		// who matches the victim's child could otherwise end the victim's run
		// with it. Opt-in, so a procedure added later that forgets it can only
		// fail to end a run early, never end another caller's.
		definite := st != StatusJukebox && st != StatusIO
		if definite && !c.Reached {
			return rs
		}
		if st == StatusIO || (definite && s.transientStat.idle()) {
			return rs
		}
		fh, err := args.Opaque()
		if err != nil {
			return rs
		}
		key, who := callWindowKey(c.Proc, fh, &args)
		if definite {
			// Only the same procedure's definite answer (OK, NOENT, ...)
			// ends the run: a GETATTR that answers OK on a handle whose
			// READ fails must not reset it.
			s.transientStat.recoveredBy(0, key, who)
		} else if s.transientStat.boundBy(0, key, who, st) != st {
			c.Res.PutUint32At(mark, uint32(StatusIO))
		}
		return rs
	}
}

// attrOfC is attrOf for a procedure answering a call: it marks the call
// [rpc.Call.Reached], because from here on an answer is about the object. A
// procedure calls it only after every check made from its arguments alone.
//
// The caller must hold [Server.fsmu].
func (s *Server) attrOfC(c *rpc.Call, e *export, path string, want objID) (fattr, Status) {
	c.Reached = true
	return s.attrOf(e, path, want)
}

// callerRefusal reports a status that answers for the caller, not the object.
func callerRefusal(st Status) bool {
	return st == StatusAccess || st == StatusROFS || st == StatusPerm
}

// callWindowKey is the window of one call: the procedure and the handle it
// began with. The child name a client chose is NOT in the key (a spray of names
// would make a row each, fill the table and push other callers' rows out); it
// is returned as who, a stand-in the row keeps to tell whether a definite answer
// is about the child that is failing. args has consumed the handle.
func callWindowKey(proc uint32, fh []byte, args *xdr.Decoder) (key string, who uint64) {
	key = fhWindowKey(fh) + "\x00proc:" + strconv.FormatUint(uint64(proc), 10)
	switch proc {
	case procLink:
		// The keyed handle is the source; the call is about the link directory
		// and the name, so both are who (the whole directory handle, not a
		// prefix that every handle of an export shares).
		if dir, err := args.Opaque(); err == nil {
			if name, err := args.Opaque(); err == nil {
				who = whoOf(string(dir) + "\x00" + string(name))
			}
		}
	case procLookup, procCreate, procMkdir, procSymlink, procMknod, procRemove, procRmdir, procRename:
		if name, err := args.Opaque(); err == nil {
			who = whoOf(string(name))
		}
	default:
		// A procedure with no name still has what tells one call from another:
		// the offset and count that follow the handle (READ, WRITE, COMMIT,
		// READDIR's cookie). They stand in for the child, so the answer to a
		// read of one range does not end the run of another range that is
		// failing. GETATTR and the like carry nothing: who 0.
		n := args.Remaining()
		if n > 12 {
			n = 12
		}
		if n > 0 {
			if b, err := args.Fixed(n); err == nil {
				who = whoOf(string(b))
			}
		}
	}
	return key, who
}

// fhArg decodes a leading fhandle3 and resolves it.
//
// garbage reports an argument that did not decode, which is an RPC-level
// failure; st reports a handle that decoded but does not name anything,
// which is an ordinary NFS error inside a successful RPC.
//
// obj is the object the handle names. The path is only where that object is
// expected to be: ⛔ a procedure must reach the path through [Server.attrOf]
// with obj, under fsmu, before it reads or changes anything there, and the
// stale-handle tests walk every procedure to hold it to that.
func (s *Server) fhArg(c *rpc.Call) (e *export, path string, obj objID, st Status, garbage bool) {
	h, err := c.Args.Opaque()
	if err != nil {
		return nil, "", objID{}, StatusOK, true
	}
	k, obj, stale, ok := s.handles.Resolve(h)
	if !ok && !stale {
		return nil, "", objID{}, StatusBadHandle, false
	}
	e = s.exportByID(k.export)
	if e == nil {
		// The handle authenticated but names no export this server has:
		// one removed from the configuration, under a shared key. Stale is
		// what a client can act on.
		return nil, "", objID{}, StatusStale, false
	}
	// ⛔ The read gate is HERE, at the one point where a handle becomes an
	// export, so that no procedure can be added later that forgets it.
	// RequireTLS is judged here too, for the same reason. It comes before
	// rediscover, so a caller the export refuses cannot make it walk.
	if r, _ := e.permits(c); !r {
		return nil, "", objID{}, StatusAccess, false
	}
	if stale {
		path, rst := s.rediscoverSt(e, idOf(h))
		if rst != StatusOK {
			return nil, "", objID{}, rst, false
		}
		k.path = path
	}
	return e, k.path, obj, StatusOK, false
}

// dirOpArg decodes a diropargs3 (directory handle plus one component).
// dirObj is the identity the directory handle carries, to be checked like
// fhArg's obj.
func (s *Server) dirOpArg(c *rpc.Call) (e *export, dir string, dirObj objID, full string, st Status, garbage bool) {
	e, dir, dirObj, fhSt, garbage := s.fhArg(c)
	if garbage {
		return nil, "", objID{}, "", StatusOK, true
	}
	// The name is decoded even when the handle was rejected. NFSv3 arguments
	// are positional with no length framing, so returning early here would
	// leave the decoder pointing at the name while the procedure reads its
	// *next* argument — and a caller sending a stale handle would get
	// GARBAGE_ARGS instead of the NFS3ERR_STALE that tells it to re-LOOKUP.
	name, err := c.Args.String()
	if err != nil {
		return nil, "", objID{}, "", StatusOK, true
	}
	if fhSt != StatusOK {
		return nil, "", objID{}, "", fhSt, false
	}
	full, st = joinName(dir, name)
	if st != StatusOK {
		return nil, "", objID{}, "", st, false
	}
	return e, dir, dirObj, full, StatusOK, false
}

// GETATTR (RFC 1813 §3.1).
func (s *Server) procGetAttr(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, st := s.attrOfC(c, e, path, obj)
	s.unlockFS(c)
	c.Res.Uint32(uint32(st))
	if st == StatusOK {
		a.encode(c.Res)
	}
	return rpc.StatusSuccess
}

// LOOKUP (RFC 1813 §3.3).
func (s *Server) procLookup(c *rpc.Call) rpc.Status {
	e, dir, dirObj, full, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	dirAttr, dirSt := s.attrOfC(c, e, dir, dirObj)
	var objAttr fattr
	objSt := dirSt
	switch {
	case dirSt == StatusOK && dirAttr.ftype != ftypeDir:
		// RFC 1813 §3.3.3: the handle must name a directory. Nothing under a
		// file or a link is looked up, so no entry is read for it.
		objSt = StatusNotDir
	case dirSt != StatusStale:
		objAttr, objSt = s.attrFor(e, full)
	}
	s.unlockFS(c)
	// A stale directory leaves objSt == dirSt, so it is answered here: the status
	// and an absent post_op_attr.
	if objSt != StatusOK {
		c.Res.Uint32(uint32(objSt))
		encodePostOp(c.Res, dirAttr, dirSt)
		return rpc.StatusSuccess
	}
	h := s.handles.Handle(e.id, full, objAttr.obj)
	c.Res.Uint32(uint32(StatusOK))
	c.Res.Opaque(h)
	encodePostOp(c.Res, objAttr, objSt)
	encodePostOp(c.Res, dirAttr, dirSt)
	return rpc.StatusSuccess
}

// ACCESS (RFC 1813 §3.4).
//
// The answer is derived from the export's read-only flag and the object's
// type, never from the caller's AUTH_UNIX uid — which is an unverified claim
// (see the package security note). A client uses this to pre-empt operations
// it would otherwise attempt and have refused; answering it honestly is what
// keeps `cp` from failing halfway rather than up front.
func (s *Server) procAccess(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	want, err := c.Args.Uint32()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, st := s.attrOfC(c, e, path, obj)
	s.unlockFS(c)
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	allowed := access3Read | access3Lookup | access3Execute
	if s.mayWrite(c, e) {
		allowed |= access3Modify | access3Extend | access3Delete
	}
	c.Res.Uint32(uint32(StatusOK))
	encodePostOp(c.Res, a, StatusOK)
	c.Res.Uint32(want & allowed)
	return rpc.StatusSuccess
}

// READLINK (RFC 1813 §3.5).
func (s *Server) procReadlink(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, aSt := s.attrOfC(c, e, path, obj)
	if aSt == StatusStale {
		s.unlockFS(c)
		c.Res.Uint32(uint32(StatusStale))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	target, err := e.fs.ReadLink(path)
	s.unlockFS(c)
	if err != nil {
		// A driver with no symlinks reports its own error here; INVAL is
		// what POSIX readlink(2) gives for a non-symlink.
		c.Res.Uint32(uint32(statusFor(err, StatusInval)))
		encodePostOp(c.Res, a, aSt)
		return rpc.StatusSuccess
	}
	c.Res.Uint32(uint32(StatusOK))
	encodePostOp(c.Res, a, aSt)
	// The target is the raw stored string. It is NOT resolved or validated
	// here: resolution is the client kernel's job and doing it server-side
	// would change what the client sees relative to a local mount.
	c.Res.String(target)
	return rpc.StatusSuccess
}

// READ (RFC 1813 §3.6).
func (s *Server) procRead(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	off, err := c.Args.Uint64()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	count, err := c.Args.Uint32()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	if count > readMax {
		count = readMax
	}
	// The reply is built as the file is read: status, attributes, then the
	// data read straight into the reply's own buffer, with the count and eof
	// in front of it filled in once the read has said what they are.
	mark := c.Res.Len()
	// One acquisition covers the attribute lookup, the open, the ReadAt, the
	// close and the post-op attributes. On an export whose driver asserts that
	// read-only path calls are safe beside each other
	// ([WithConcurrentPathOps]) it is the shared one, so READs overlap and
	// never wait for each other; otherwise the driver contract
	// (interface v0.5.0) allows only the exclusive one, and readAt may trade it
	// for the shared one around ReadAt alone ([WithConcurrentReads]).
	if e.pathOps {
		s.lockFSIO(c)
	} else {
		s.lockFS(c)
	}
	a, aSt := s.attrOfC(c, e, path, obj)
	if aSt != StatusOK {
		st = aSt
	} else if a.ftype == ftypeDir {
		st = StatusIsDir
	} else {
		c.Res.Uint32(uint32(StatusOK))
		encodePostOp(c.Res, a, aSt)
		at := c.Res.Len()
		c.Res.Uint32(0) // count
		c.Res.Bool(false)
		var eof bool
		var n int
		n, eof, st = s.readAt(e, path, off, int(count), c.Res)
		if st == StatusOK {
			c.Res.PutUint32At(at, uint32(n))
			if eof {
				c.Res.PutUint32At(at+4, 1)
			}
		}
	}
	if e.pathOps {
		s.unlockFSIO(c)
	} else {
		s.unlockFS(c)
	}
	if st != StatusOK {
		c.Res.Truncate(mark)
		c.Res.Uint32(uint32(st))
		encodePostOp(c.Res, a, aSt)
	}
	return rpc.StatusSuccess
}

// readAt reads one range into res, as the opaque data of a READ reply, using
// the driver's random-access reader when it has one. It returns how many
// bytes it read and whether they end the file; on a failure it has encoded
// nothing.
//
// # The fallback, and what it costs
//
// A driver that does not implement the optional Opener capability is read
// through ReadFile, which materialises the *entire file* in memory for every
// READ request. A client streaming a 4 GiB image in 1 MiB reads therefore
// causes 4096 full-file reads — quadratic time and a 4 GiB allocation each
// time. This is correct but only usable for small files; the fix is for the
// driver to implement OpenFile, not for this module to cache, because a cache
// would have to guess when the underlying image changed.
//
// The caller must hold [Server.fsmu]: exclusively, or shared when the export
// has [WithConcurrentPathOps].
func (s *Server) readAt(e *export, path string, off uint64, count int, res *xdr.Encoder) (int, bool, Status) {
	if e.open != nil {
		f, err := e.openFile(path)
		if err != nil {
			return 0, false, statusFor(err, StatusIO)
		}
		defer f.Close()
		size := f.Size()
		if off >= uint64(size) {
			res.Opaque(nil)
			return 0, true, StatusOK
		}
		if remaining := uint64(size) - off; uint64(count) > remaining {
			count = int(remaining)
		}
		n, err := res.OpaqueFrom(count, func(buf []byte) (int, error) {
			// ReadAt is the one driver call documented as safe beside
			// others (interface v0.5.0, File), so it alone lets go of the
			// exclusive lock: the open above and the Close below, which the
			// contract says nothing about, do not. It is opt-in
			// ([WithConcurrentReads]): measured on a host directory, where
			// ReadAt is one pread, the three lock transitions cost 25% of
			// throughput over 4 and 8 connections, and only a driver whose
			// ReadAt is expensive gains from the overlap.
			if e.concurrentReads && !e.pathOps { // pathOps: already shared
				// The call's hold record (c.Held) is left alone: this window
				// is closed by the deferred swap back, which runs on a panic
				// too, so the record is true again whenever the call unwinds.
				s.fsmu.Unlock()
				s.fsmu.LockIO()
				defer func() {
					s.fsmu.UnlockIO()
					s.fsmu.Lock()
				}()
			}
			n, err := f.ReadAt(buf, int64(off))
			// io.ReaderAt is allowed to return io.EOF together with a full read.
			if err != nil && !(errors.Is(err, io.EOF) && n == len(buf)) {
				return 0, err
			}
			return n, nil
		})
		if err != nil {
			return 0, false, statusFor(err, StatusIO)
		}
		return n, off+uint64(n) >= uint64(size), StatusOK
	}

	// Bounded: a file larger than the export's bound is not loaded whole to
	// answer a request for a range of it (see WithMaxFallbackRead).
	if limit := e.fallbackLimit(); limit >= 0 {
		st, err := e.fs.Stat(path)
		if err != nil {
			return 0, false, statusFor(err, StatusIO)
		}
		if st.Size() > uint64(limit) {
			return 0, false, StatusIO
		}
	}
	data, err := e.fs.ReadFile(path)
	if err != nil {
		return 0, false, statusFor(err, StatusIO)
	}
	if limit := e.fallbackLimit(); limit >= 0 && int64(len(data)) > limit {
		return 0, false, StatusIO // it grew between the Stat and the read
	}
	if off >= uint64(len(data)) {
		res.Opaque(nil)
		return 0, true, StatusOK
	}
	end := off + uint64(count)
	if end > uint64(len(data)) {
		end = uint64(len(data))
	}
	res.Opaque(data[off:end])
	return int(end - off), end >= uint64(len(data)), StatusOK
}

// listDir enumerates a directory's entry names.
//
// "." and ".." are stripped: FAT and several other formats store them as real
// on-disk entries, so passing the driver's list straight through would emit
// them twice — once from the format and once from the synthetic pair every
// NFS READDIR must produce.
//
// The caller must hold [Server.fsmu].
func (s *Server) listDir(e *export, path string) ([]string, Status) {
	return s.listDirWith(e, path, statusFor)
}

// listDirWith is listDir with the classification of a failure chosen by the
// caller: a walk passes [liveStatus].
func (s *Server) listDirWith(e *export, path string, classify func(error, Status) Status) ([]string, Status) {
	ents, err := e.fs.ListDir(path)
	if err != nil {
		return nil, s.transientStat.bound(e.id, listKey(path), classify(err, StatusNotDir))
	}
	names := make([]string, 0, len(ents))
	for _, ent := range ents {
		n := ent.Name()
		if n == "." || n == ".." || n == "" {
			continue
		}
		names = append(names, n)
	}
	return names, StatusOK
}

// cookieVerf hashes a directory's entry names.
//
// NFSv3 cookies are opaque indices into a listing the server does not keep,
// so a client resuming a READDIR must be told if the listing changed under
// it. The verifier is that signal: a changed directory produces a different
// hash, and the resumed call is answered NFS3ERR_BAD_COOKIE — a re-listing —
// instead of silently skipping or repeating entries.
func cookieVerf(names []string) uint64 {
	h := fnv.New64a()
	for _, n := range names {
		h.Write([]byte(n))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// readdirCommon decodes the arguments shared by READDIR and READDIRPLUS and
// produces the entry list to resume from.
//
// Its directory attributes are checked against the handle's identity before
// the listing, under fsmu: a stale directory is NFS3ERR_STALE, and the
// attributes it returns are then the ones to reply with.
func (s *Server) readdirCommon(c *rpc.Call) (e *export, path string, names []string, start int, dirAttr fattr, st Status, garbage bool) {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return nil, "", nil, 0, fattr{}, StatusOK, true
	}
	cookie, err := c.Args.Uint64()
	if err != nil {
		return nil, "", nil, 0, fattr{}, StatusOK, true
	}
	verfBytes, err := c.Args.Fixed(8)
	if err != nil {
		return nil, "", nil, 0, fattr{}, StatusOK, true
	}
	// fsmu is taken only now, AFTER fhArg: fhArg may call rediscover, which
	// takes fsmu itself, and the lock is not re-entrant. Every non-garbage
	// return below leaves fsmu held for the caller to release.
	s.lockFS(c)
	if st != StatusOK {
		return e, path, nil, 0, fattr{}, st, false
	}
	dirAttr, st = s.attrOfC(c, e, path, obj)
	if st != StatusOK {
		return e, path, nil, 0, fattr{}, st, false
	}
	names, st = s.listDir(e, path)
	if st != StatusOK {
		return e, path, nil, 0, fattr{}, st, false
	}
	// Entries 0 and 1 are the synthetic "." and ".."; cookies are
	// one-based so that cookie 0 unambiguously means "from the start".
	total := len(names) + 2
	if cookie > uint64(total) {
		return e, path, nil, 0, dirAttr, StatusBadCookie, false
	}
	if cookie != 0 {
		var want [8]byte
		binary.BigEndian.PutUint64(want[:], cookieVerf(names))
		if string(verfBytes) != string(want[:]) {
			return e, path, nil, 0, dirAttr, StatusBadCookie, false
		}
	}
	return e, path, names, int(cookie), dirAttr, StatusOK, false
}

// entryName maps a listing index to its name; 0 and 1 are the synthetic pair.
func entryName(names []string, i int) string {
	switch i {
	case 0:
		return "."
	case 1:
		return ".."
	default:
		return names[i-2]
	}
}

// entryPath maps a listing index to a full path inside the export.
func entryPath(dir string, names []string, i int) string {
	switch i {
	case 0:
		return dir
	case 1:
		return parentOf(dir)
	default:
		p, _ := joinName(dir, names[i-2])
		return p
	}
}

// READDIR (RFC 1813 §3.16).
func (s *Server) procReaddir(c *rpc.Call) rpc.Status {
	e, path, names, start, dirAttr, st, garbage := s.readdirCommon(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	count, err := c.Args.Uint32()
	if err != nil {
		s.unlockFS(c)
		return rpc.StatusGarbageArgs
	}
	dirSt := st
	type item struct {
		fileid uint64
		name   string
		cookie uint64
	}
	var items []item
	eof := true
	if st == StatusOK {
		budget := int(count)
		if budget > dirPref {
			budget = dirPref
		}
		// 88 bytes covers the reply header, dir attributes and the trailing
		// eof flag; each entry costs 24 bytes plus its padded name.
		used := 88
		for i := start; i < len(names)+2; i++ {
			name := entryName(names, i)
			cost := 24 + (len(name)+3)/4*4
			if used+cost > budget && len(items) > 0 {
				eof = false
				break
			}
			used += cost
			a, aSt := s.attrFor(e, entryPath(path, names, i))
			id := uint64(i + 1)
			if aSt == StatusOK {
				id = a.fileid
			}
			items = append(items, item{fileid: id, name: name, cookie: uint64(i + 1)})
		}
	}
	verf := cookieVerf(names)
	s.unlockFS(c)

	c.Res.Uint32(uint32(st))
	if st != StatusOK {
		encodePostOp(c.Res, dirAttr, dirSt)
		return rpc.StatusSuccess
	}
	encodePostOp(c.Res, dirAttr, dirSt)
	var vb [8]byte
	binary.BigEndian.PutUint64(vb[:], verf)
	c.Res.Fixed(vb[:])
	for _, it := range items {
		c.Res.Bool(true)
		c.Res.Uint64(it.fileid)
		c.Res.String(it.name)
		c.Res.Uint64(it.cookie)
	}
	c.Res.Bool(false)
	c.Res.Bool(eof)
	return rpc.StatusSuccess
}

// READDIRPLUS (RFC 1813 §3.17).
//
// It is the same walk as READDIR with attributes and a file handle attached
// to every entry, which is what turns `ls -l` from one round trip per file
// into one for the whole directory.
func (s *Server) procReaddirPlus(c *rpc.Call) rpc.Status {
	e, path, names, start, dirAttr, st, garbage := s.readdirCommon(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	dircount, err := c.Args.Uint32()
	if err != nil {
		s.unlockFS(c)
		return rpc.StatusGarbageArgs
	}
	maxcount, err := c.Args.Uint32()
	if err != nil {
		s.unlockFS(c)
		return rpc.StatusGarbageArgs
	}
	_ = dircount
	dirSt := st
	type item struct {
		name   string
		cookie uint64
		attr   fattr
		attrSt Status
		fh     []byte
	}
	var items []item
	eof := true
	if st == StatusOK {
		budget := int(maxcount)
		if budget <= 0 || budget > dirPref {
			budget = dirPref
		}
		// A plus entry adds ~88 bytes of attributes and a 64-byte handle to
		// READDIR's 24; 200 is the conservative constant that keeps the
		// reply inside maxcount without encoding it twice to find out.
		used := 128
		for i := start; i < len(names)+2; i++ {
			name := entryName(names, i)
			cost := 200 + (len(name)+3)/4*4
			if used+cost > budget && len(items) > 0 {
				eof = false
				break
			}
			used += cost
			full := entryPath(path, names, i)
			a, aSt := s.attrFor(e, full)
			var fh []byte
			if aSt == StatusOK {
				fh = s.handles.Handle(e.id, full, a.obj)
			}
			items = append(items, item{
				name: name, cookie: uint64(i + 1),
				attr: a, attrSt: aSt, fh: fh,
			})
		}
	}
	verf := cookieVerf(names)
	s.unlockFS(c)

	c.Res.Uint32(uint32(st))
	encodePostOp(c.Res, dirAttr, dirSt)
	if st != StatusOK {
		return rpc.StatusSuccess
	}
	var vb [8]byte
	binary.BigEndian.PutUint64(vb[:], verf)
	c.Res.Fixed(vb[:])
	for _, it := range items {
		c.Res.Bool(true)
		id := it.cookie
		if it.attrSt == StatusOK {
			id = it.attr.fileid
		}
		c.Res.Uint64(id)
		c.Res.String(it.name)
		c.Res.Uint64(it.cookie)
		encodePostOp(c.Res, it.attr, it.attrSt)
		// post_op_fh3. Omitting it is legal and costs the client one LOOKUP,
		// which is why a handle-table overflow degrades rather than fails.
		if it.fh != nil {
			c.Res.Bool(true)
			c.Res.Opaque(it.fh)
		} else {
			c.Res.Bool(false)
		}
	}
	c.Res.Bool(false)
	c.Res.Bool(eof)
	return rpc.StatusSuccess
}

// FSSTAT (RFC 1813 §3.18).
func (s *Server) procFsstat(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, aSt := s.attrOfC(c, e, path, obj)
	s.unlockFS(c)
	if aSt == StatusStale {
		c.Res.Uint32(uint32(aSt))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	c.Res.Uint32(uint32(StatusOK))
	encodePostOp(c.Res, a, aSt)
	// tbytes / fbytes / abytes. Zero means "unknown" here — see
	// [WithCapacity] for why nothing is invented.
	total, avail := e.total, e.avail
	if e.capacity != nil {
		total, avail = e.capacity()
	}
	c.Res.Uint64(total)
	c.Res.Uint64(avail)
	c.Res.Uint64(avail)
	// tfiles / ffiles / afiles: no driver exposes an inode count.
	c.Res.Uint64(0)
	c.Res.Uint64(0)
	c.Res.Uint64(0)
	// invarsec: 0 means "make no assumption about how long this stays
	// valid", which is the only truthful answer for a mutable image.
	c.Res.Uint32(0)
	return rpc.StatusSuccess
}

// FSINFO (RFC 1813 §3.19).
func (s *Server) procFsinfo(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, aSt := s.attrOfC(c, e, path, obj)
	s.unlockFS(c)
	if aSt == StatusStale {
		c.Res.Uint32(uint32(aSt))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	c.Res.Uint32(uint32(StatusOK))
	encodePostOp(c.Res, a, aSt)
	c.Res.Uint32(readMax)  // rtmax
	c.Res.Uint32(readMax)  // rtpref
	c.Res.Uint32(512)      // rtmult
	c.Res.Uint32(writeMax) // wtmax
	c.Res.Uint32(writeMax) // wtpref
	c.Res.Uint32(512)      // wtmult
	c.Res.Uint32(dirPref)  // dtpref
	c.Res.Uint64(1<<63 - 1)
	// time_delta 1s: the timestamps this server reports have one-second
	// resolution, so claiming better would invite a client to expect an
	// mtime change it will never observe.
	c.Res.Uint32(1)
	c.Res.Uint32(0)
	props := fsf3Symlink | fsf3Homogeneous | fsf3CanSetTime
	if _, ok := e.fs.(filesystem.HardLinker); ok {
		props |= fsf3Link
	}
	c.Res.Uint32(props)
	return rpc.StatusSuccess
}

// PATHCONF (RFC 1813 §3.20).
func (s *Server) procPathconf(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		c.Res.Uint32(uint32(st))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, aSt := s.attrOfC(c, e, path, obj)
	s.unlockFS(c)
	if aSt == StatusStale {
		c.Res.Uint32(uint32(aSt))
		c.Res.Bool(false)
		return rpc.StatusSuccess
	}
	c.Res.Uint32(uint32(StatusOK))
	encodePostOp(c.Res, a, aSt)
	linkmax := uint32(1)
	if _, ok := e.fs.(filesystem.HardLinker); ok {
		linkmax = 32000
	}
	c.Res.Uint32(linkmax)
	c.Res.Uint32(nameMax)
	c.Res.Bool(true)  // no_trunc: an over-long name is refused, not silently cut
	c.Res.Bool(true)  // chown_restricted
	c.Res.Bool(false) // case_insensitive: unknowable through the interface
	c.Res.Bool(true)  // case_preserving
	return rpc.StatusSuccess
}
