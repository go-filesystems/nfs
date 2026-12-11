package nfs

import (
	"errors"
	"math"
	"os"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/xdr"
)

// writeVerf is the write verifier returned by WRITE and COMMIT.
//
// A client compares it across calls to learn whether the server restarted and
// therefore whether unstable writes it had not yet committed are lost. This
// server only ever answers FILE_SYNC — a driver's WriteFile has already
// reached the backing image before the reply is built — so nothing is ever at
// risk, but the field must still change across restarts to stay truthful. It
// is derived from the handle store's epoch, which is exactly "this process
// instance".
//
// It also changes after every write this instance may have lost: a WriteAt,
// Sync, Close or WriteFile that failed, or a volume Sync that failed, may have
// dropped data an earlier UNSTABLE WRITE left in the driver, and a COMMIT that
// answered the old verifier would tell the client that data is safe (RFC 1813
// §3.3.7: the verifier changes whenever uncommitted data may be lost). The
// generation is multiplied by an odd constant, so each generation of one epoch
// gives a different verifier.
func (s *Server) writeVerf() []byte {
	v := s.handles.epoch + s.verfGen.Load()*0x9e3779b97f4a7c15
	var b [8]byte
	for i := range 8 {
		b[i] = byte(v >> (56 - 8*i))
	}
	return b[:]
}

// writeLost records a write that may have lost data: the next verifier differs
// from every one handed out before it.
func (s *Server) writeLost() { s.verfGen.Add(1) }

// volumeSyncer is a Filesystem that can be asked to put everything it has
// accepted on its backing store: (*hfsplus.Volume).Sync is one. WRITE and COMMIT
// use it for a driver whose files have no Sync of their own.
type volumeSyncer interface{ Sync() error }

// sattr is a decoded sattr3 (RFC 1813 §2.5): every field optional.
type sattr struct {
	modeSet bool
	mode    uint32
	uidSet  bool
	uid     uint32
	gidSet  bool
	gid     uint32
	sizeSet bool
	size    uint64
	// atimeHow and mtimeHow are time_how: 0 DONT_CHANGE, 1 SET_TO_SERVER_TIME,
	// 2 SET_TO_CLIENT_TIME.
	atimeHow, mtimeHow uint32
	atime, mtime       uint32
}

// decodeSattr reads an sattr3.
func decodeSattr(d *xdr.Decoder) (sattr, error) {
	var a sattr
	var err error
	if a.modeSet, err = d.Bool(); err != nil {
		return a, err
	}
	if a.modeSet {
		if a.mode, err = d.Uint32(); err != nil {
			return a, err
		}
	}
	if a.uidSet, err = d.Bool(); err != nil {
		return a, err
	}
	if a.uidSet {
		if a.uid, err = d.Uint32(); err != nil {
			return a, err
		}
	}
	if a.gidSet, err = d.Bool(); err != nil {
		return a, err
	}
	if a.gidSet {
		if a.gid, err = d.Uint32(); err != nil {
			return a, err
		}
	}
	if a.sizeSet, err = d.Bool(); err != nil {
		return a, err
	}
	if a.sizeSet {
		if a.size, err = d.Uint64(); err != nil {
			return a, err
		}
	}
	if a.atimeHow, err = d.Uint32(); err != nil {
		return a, err
	}
	if a.atimeHow == 2 {
		if a.atime, err = d.Uint32(); err != nil {
			return a, err
		}
		if _, err = d.Uint32(); err != nil {
			return a, err
		}
	}
	if a.mtimeHow, err = d.Uint32(); err != nil {
		return a, err
	}
	if a.mtimeHow == 2 {
		if a.mtime, err = d.Uint32(); err != nil {
			return a, err
		}
		if _, err = d.Uint32(); err != nil {
			return a, err
		}
	}
	return a, nil
}

// perm turns an optional sattr3 mode into an os.FileMode for the driver
// calls that take one, defaulting to 0644 for files.
func (a sattr) perm(def os.FileMode) os.FileMode {
	if !a.modeSet {
		return def
	}
	return os.FileMode(a.mode & 0o7777)
}

// applySattr applies what the driver can actually do.
//
// Attributes the driver cannot set are ignored rather than refused, with one
// exception: size. Silently ignoring a truncate would let a client believe a
// file is empty when it is not, which is data loss in the direction that
// matters; ignoring an unsettable mode or timestamp merely means the client's
// next GETATTR shows the old value, which it can see for itself.
//
// The caller must hold [Server.fsmu].
func (s *Server) applySattr(e *export, path string, a sattr) Status {
	if a.sizeSet {
		t, ok := e.fs.(filesystem.Truncater)
		if !ok {
			return StatusNotSupp
		}
		if err := t.Truncate(path, int64(a.size)); err != nil {
			return statusFor(err, StatusIO)
		}
	}
	m, ok := e.fs.(filesystem.MetadataSetter)
	if !ok {
		return StatusOK
	}
	if a.modeSet {
		if err := m.Chmod(path, os.FileMode(a.mode&0o7777)); err != nil {
			return statusFor(err, StatusIO)
		}
	}
	if a.uidSet || a.gidSet {
		uid, gid := a.uid, a.gid
		if !(a.uidSet && a.gidSet) {
			// RFC 1813 3.3.2: a field that is not set is not changed. Chown takes
			// both, so the other one is read; with no way to read it the change
			// is refused, never made with a 0 the client did not send.
			r, ok := e.fs.(OwnerReader)
			if !ok {
				return StatusNotSupp
			}
			cu, cg, err := r.Owner(path)
			if err != nil {
				return statusFor(err, StatusIO)
			}
			if !a.uidSet {
				uid = cu
			}
			if !a.gidSet {
				gid = cg
			}
		}
		if err := m.Chown(path, uid, gid); err != nil {
			return statusFor(err, StatusIO)
		}
	}
	if a.atimeHow != 0 || a.mtimeHow != 0 {
		now := time.Now()
		at, mt := now, now
		if a.atimeHow == 2 {
			at = time.Unix(int64(a.atime), 0)
		}
		if a.mtimeHow == 2 {
			mt = time.Unix(int64(a.mtime), 0)
		}
		if err := m.Chtimes(path, at, mt); err != nil {
			return statusFor(err, StatusIO)
		}
	}
	return StatusOK
}

// wccFail encodes a failed mutating reply: status plus a wcc_data whose
// "before" is absent.
func wccFail(res *xdr.Encoder, st Status, after fattr, afterSt Status) {
	res.Uint32(uint32(st))
	encodeWcc(res, fattr{}, false, after, afterSt)
}

// SETATTR (RFC 1813 §3.2).
func (s *Server) procSetAttr(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	a, err := decodeSattr(c.Args)
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	guard, err := c.Args.Bool()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	var guardCtime, guardCtimeNs uint32
	if guard {
		if guardCtime, err = c.Args.Uint32(); err != nil {
			return rpc.StatusGarbageArgs
		}
		if guardCtimeNs, err = c.Args.Uint32(); err != nil {
			return rpc.StatusGarbageArgs
		}
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	before, beforeSt := s.attrOfC(c, e, path, obj)
	if beforeSt != StatusOK {
		wccFail(c.Res, beforeSt, fattr{}, beforeSt)
		return rpc.StatusSuccess
	}
	if !s.mayWrite(c, e) {
		wccFail(c.Res, StatusROFS, before, StatusOK)
		return rpc.StatusSuccess
	}
	// The guard is the protocol's compare-and-set: apply only if nothing has
	// changed the object since the client last looked.
	if guard && (guardCtime != before.ctime || guardCtimeNs != before.ctimeNs) {
		wccFail(c.Res, StatusNotSync, before, StatusOK)
		return rpc.StatusSuccess
	}
	st = s.applySattr(e, path, a)
	after, afterSt := s.attrFor(e, path)
	c.Res.Uint32(uint32(st))
	encodeWcc(c.Res, before, true, after, afterSt)
	return rpc.StatusSuccess
}

// WRITE (RFC 1813 §3.7).
//
// # Positional when the driver can, read-modify-write when it cannot
//
// A WRITE names an offset. Whether this server can honour it as an offset
// depends entirely on the driver:
//
//   - The driver implements [github.com/go-filesystems/interface.Opener] and
//     the [github.com/go-filesystems/interface.File] it returns is also a
//     [github.com/go-filesystems/interface.WritableFile]: the bytes go where
//     the client put them, and the cost is the bytes themselves.
//   - Otherwise [github.com/go-filesystems/interface.Filesystem] offers only
//     WriteFile, which replaces a WHOLE file. The request then costs
//     O(filesize): read everything, splice, write everything back. A client
//     streaming a file in wtpref-sized blocks pays that per block, so the
//     transfer is quadratic in the file's size.
//
// The second path is not a theoretical cost. Against a FAT32 image with no
// positional write, a 2 MiB sequential dd in 64 KiB blocks over a real Linux
// kernel NFS mount took 23 s — 90 kB/s — and a soft,timeo=50 mount gave up
// with EIO partway through, because one WRITE round-trip exceeded the
// client's timeout. It is kept because it is the only thing a read-only-ish
// driver can do, and because a correct slow answer beats NFS3ERR_NOTSUPP; it
// is not kept because it is acceptable.
func (s *Server) procWrite(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	off, err := c.Args.Uint64()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	if _, err = c.Args.Uint32(); err != nil { // count, redundant with len(data)
		return rpc.StatusGarbageArgs
	}
	stable, err := c.Args.Uint32()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	data, err := c.Args.Opaque()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	if len(data) > writeMax {
		wccFail(c.Res, StatusInval, fattr{}, StatusNoEnt)
		return rpc.StatusSuccess
	}
	// off is a uint64 off the wire and len(data) is bounded by writeMax, but
	// the sum still has to be expressible as the int64 every driver offset
	// is, or the positional path would hand a negative offset to a WriteAt.
	// Refusing here also spares the fallback a make() of absurd size.
	if off > math.MaxInt64-uint64(len(data)) {
		wccFail(c.Res, StatusInval, fattr{}, StatusNoEnt)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	before, beforeSt := s.attrOfC(c, e, path, obj)
	if beforeSt != StatusOK {
		wccFail(c.Res, beforeSt, fattr{}, beforeSt)
		return rpc.StatusSuccess
	}
	if !s.mayWrite(c, e) {
		wccFail(c.Res, StatusROFS, before, StatusOK)
		return rpc.StatusSuccess
	}
	if before.ftype == ftypeDir {
		wccFail(c.Res, StatusIsDir, before, StatusOK)
		return rpc.StatusSuccess
	}
	st, whole := s.writeAt(e, path, off, data, os.FileMode(before.mode))
	if st != StatusOK {
		wccFail(c.Res, st, before, StatusOK)
		return rpc.StatusSuccess
	}
	committed := writeFileSync
	if vs, ok := e.fs.(volumeSyncer); ok && whole {
		// A WriteFile through a driver that can also be synced (hfsplus at
		// mounted or lazy durability) has not necessarily reached the medium.
		// Stability the client asked for is honoured with a Sync; an UNSTABLE
		// WRITE is answered UNSTABLE, so the client sends the COMMIT that
		// syncs (RFC 1813 §3.21).
		if stable == writeUnstable {
			committed = writeUnstable
		} else if err := vs.Sync(); err != nil {
			s.writeLost()
			wccFail(c.Res, StatusIO, before, StatusOK)
			return rpc.StatusSuccess
		}
	}
	after, afterSt := s.attrFor(e, path)
	c.Res.Uint32(uint32(StatusOK))
	encodeWcc(c.Res, before, true, after, afterSt)
	c.Res.Uint32(uint32(len(data)))
	c.Res.Uint32(committed)
	c.Res.Fixed(s.writeVerf())
	return rpc.StatusSuccess
}

// Bounds on the read-modify-write fallback in [Server.writeAt], which holds the
// whole file in memory.
const (
	// fallbackMaxGrowth is how far past the current end one WRITE may extend
	// a file. It is generous — a client flushing dirty pages out of order
	// writes ahead of the end by a few wsize at most — and it is what stops
	// one call from asking for an arbitrary allocation.
	fallbackMaxGrowth = 8 << 20
	// fallbackMaxSize is the largest file the fallback will grow. A driver
	// without positional writes rewrites the whole file on every WRITE, so a
	// file this size is already far beyond what that path serves usefully.
	fallbackMaxSize = 1 << 30
)

// writeAt lands data at off, positionally when the driver allows it.
//
// The probe is on the FILE, not on the driver, and that distinction is the
// reason this is a separate function rather than a branch inside procWrite:
// a driver may open one file writably and hand back a plain, read-only File
// for another — ext4 does exactly that for an inode whose body is inline or
// mapped by the old block map rather than by extents. Falling back per file
// keeps those files working at the slow-but-correct speed while every other
// file on the same volume gets the fast path.
//
// Failure of the positional path is reported, never retried through the
// fallback. A WriteAt that failed halfway has already changed the file, and
// re-splicing the same request over the result would write the client's bytes
// twice or paper over a real medium error; the client's own retry, which
// carries the same offset and the same bytes, is the correct recovery.
//
// The caller must hold [Server.fsmu].
//
// whole is true when the data went through the whole-file path, which hands the
// driver a WriteFile and never a Sync: procWrite then syncs the filesystem
// itself, if it can be.
func (s *Server) writeAt(e *export, path string, off uint64, data []byte, perm os.FileMode) (st Status, whole bool) {
	if e.open != nil {
		f, err := e.openFile(path)
		if err != nil {
			return statusFor(err, StatusIO), false
		}
		if w, ok := f.(WritableFile); ok {
			// Close's error matters here in a way it does not on the read
			// path: it is a driver's last chance to report that a write it
			// buffered could not be flushed, and swallowing it would let the
			// server answer FILE_SYNC for bytes that never landed.
			if _, err := w.WriteAt(data, int64(off)); err != nil {
				s.writeLost()
				f.Close()
				return statusFor(err, StatusIO), false
			}
			// Sync before Close, so the FILE_SYNC this server always answers
			// with is a claim the driver has actually been asked to honour.
			// NFSv3 §3.21 lets a server promise stability only if it can.
			if err := w.Sync(); err != nil {
				s.writeLost()
				f.Close()
				return statusFor(err, StatusIO), false
			}
			if err := f.Close(); err != nil {
				s.writeLost()
				return statusFor(err, StatusIO), false
			}
			return StatusOK, false
		}
		// Openable but not writable: fall through to read-modify-write, and
		// release the handle first so the driver is not asked to serve a
		// WriteFile on a path it still has open.
		if err := f.Close(); err != nil {
			return statusFor(err, StatusIO), true
		}
	}
	cur, err := e.fs.ReadFile(path)
	if err != nil {
		return statusFor(err, StatusIO), true
	}
	end := off + uint64(len(data))
	if end > uint64(len(cur)) {
		// The fallback materialises the whole file, so the offset decides
		// the allocation: a WRITE at 2^62 was a make() the runtime refused
		// with a panic, and one at 2^38 an allocation that took the process
		// down with it. Growth is therefore bounded — both past the current
		// end and in absolute size — and refused with NFS3ERR_FBIG, which
		// is what RFC 1813 gives a write that would make a file larger than
		// the server can hold.
		if end-uint64(len(cur)) > fallbackMaxGrowth || end > fallbackMaxSize {
			return StatusFBig, true
		}
		grown := make([]byte, end)
		copy(grown, cur)
		cur = grown
	}
	copy(cur[off:], data)
	if err := e.fs.WriteFile(path, cur, perm); err != nil {
		s.writeLost()
		return statusFor(err, StatusIO), true
	}
	return StatusOK, true
}

// createReply encodes the shared tail of CREATE, MKDIR and SYMLINK.
func (s *Server) createReply(c *rpc.Call, e *export, dir, full string, before fattr, beforeOK bool) {
	na, naSt := s.attrFor(e, full)
	dirAfter, dirAfterSt := s.attrFor(e, dir)
	c.Res.Uint32(uint32(StatusOK))
	if naSt != StatusOK {
		// The object was made, but its identity could not be read just now
		// (na.obj is zero): a handle minted from it would be stale for ever.
		// No handle and no attributes make the client LOOKUP the name, which
		// answers JUKEBOX or the real handle.
		c.Res.Bool(false)
		c.Res.Bool(false)
	} else {
		c.Res.Bool(true)
		c.Res.Opaque(s.handles.Handle(e.id, full, na.obj))
		encodePostOp(c.Res, na, naSt)
	}
	encodeWcc(c.Res, before, beforeOK, dirAfter, dirAfterSt)
}

// mutablePrologue performs the checks every creating procedure shares.
//
// The caller must hold [Server.fsmu].
func (s *Server) mutablePrologue(c *rpc.Call, e *export, dir string, dirObj objID) (before fattr, st Status) {
	before, st, allowed := s.mutableCheck(e, c, dir, dirObj)
	if allowed {
		c.Reached = true
	}
	return before, st
}

// mutableCheck is mutablePrologue without marking the call: allowed reports
// that the caller may write the export. A procedure that holds a second
// handle marks the call itself, once every handle is resolved, so that an
// answer about the other handle never counts as one about the keyed object.
//
// The caller must hold [Server.fsmu].
func (s *Server) mutableCheck(e *export, c *rpc.Call, dir string, dirObj objID) (before fattr, st Status, allowed bool) {
	before, st = s.attrOf(e, dir, dirObj)
	allowed = s.mayWrite(c, e)
	if st != StatusOK {
		return fattr{}, st, allowed
	}
	if !allowed {
		return before, StatusROFS, false
	}
	if before.ftype != ftypeDir {
		return before, StatusNotDir, true
	}
	return before, StatusOK, true
}

// CREATE (RFC 1813 §3.8).
func (s *Server) procCreate(c *rpc.Call) rpc.Status {
	e, dir, dirObj, full, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	how, err := c.Args.Uint32()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	var attrs sattr
	switch how {
	case createUnchecked, createGuarded:
		if attrs, err = decodeSattr(c.Args); err != nil {
			return rpc.StatusGarbageArgs
		}
	case createExclusive:
		// The 8-byte verifier is meant to be stored with the file so a
		// retransmitted EXCLUSIVE create is recognised as a duplicate. No
		// driver has anywhere to put it, so exclusive create degrades to
		// guarded — which is safe (it still refuses to clobber) and merely
		// loses idempotence across a retransmit.
		if _, err = c.Args.Fixed(8); err != nil {
			return rpc.StatusGarbageArgs
		}
		how = createGuarded
	default:
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	before, st := s.mutablePrologue(c, e, dir, dirObj)
	if st != StatusOK {
		wccFail(c.Res, st, before, StatusOK)
		return rpc.StatusSuccess
	}
	existed := false
	if _, err := e.fs.Stat(full); err == nil {
		existed = true
		if how == createGuarded {
			wccFail(c.Res, StatusExist, before, StatusOK)
			return rpc.StatusSuccess
		}
	}
	if err := e.fs.WriteFile(full, nil, attrs.perm(0o644)); err != nil {
		wccFail(c.Res, statusFor(err, StatusIO), before, StatusOK)
		return rpc.StatusSuccess
	}
	// An UNCHECKED create over an existing file truncates the same object; only
	// a new file is a new identity.
	if !existed {
		s.handles.gens.forget(e.id, e.tok, full)
	}
	s.createReply(c, e, dir, full, before, true)
	return rpc.StatusSuccess
}

// MKDIR (RFC 1813 §3.9).
func (s *Server) procMkdir(c *rpc.Call) rpc.Status {
	e, dir, dirObj, full, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	attrs, err := decodeSattr(c.Args)
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	before, st := s.mutablePrologue(c, e, dir, dirObj)
	if st != StatusOK {
		wccFail(c.Res, st, before, StatusOK)
		return rpc.StatusSuccess
	}
	if _, err := e.fs.Stat(full); err == nil {
		wccFail(c.Res, StatusExist, before, StatusOK)
		return rpc.StatusSuccess
	}
	if err := e.fs.MkDir(full, attrs.perm(0o755)); err != nil {
		wccFail(c.Res, statusFor(err, StatusIO), before, StatusOK)
		return rpc.StatusSuccess
	}
	s.handles.gens.forget(e.id, e.tok, full)
	s.createReply(c, e, dir, full, before, true)
	return rpc.StatusSuccess
}

// SYMLINK (RFC 1813 §3.10).
func (s *Server) procSymlink(c *rpc.Call) rpc.Status {
	e, dir, dirObj, full, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if _, err := decodeSattr(c.Args); err != nil {
		return rpc.StatusGarbageArgs
	}
	target, err := c.Args.String()
	if err != nil {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	before, st := s.mutablePrologue(c, e, dir, dirObj)
	if st != StatusOK {
		wccFail(c.Res, st, before, StatusOK)
		return rpc.StatusSuccess
	}
	sym, ok := e.fs.(filesystem.Symlinker)
	if !ok {
		wccFail(c.Res, StatusNotSupp, before, StatusOK)
		return rpc.StatusSuccess
	}
	if err := sym.Symlink(target, full); err != nil {
		wccFail(c.Res, statusFor(err, StatusIO), before, StatusOK)
		return rpc.StatusSuccess
	}
	s.handles.gens.forget(e.id, e.tok, full)
	s.createReply(c, e, dir, full, before, true)
	return rpc.StatusSuccess
}

// MKNOD (RFC 1813 §3.11).
//
// Device, socket and FIFO nodes have no representation in the Filesystem
// contract, so this is a truthful NFS3ERR_NOTSUPP rather than a silent
// regular file — which is what a client would otherwise have to discover by
// reading back something that is not a device.
func (s *Server) procMknod(c *rpc.Call) rpc.Status {
	e, dir, dirObj, _, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	before, beforeSt := s.attrOfC(c, e, dir, dirObj)
	s.unlockFS(c)
	if beforeSt == StatusStale {
		wccFail(c.Res, StatusStale, fattr{}, StatusStale)
		return rpc.StatusSuccess
	}
	wccFail(c.Res, StatusNotSupp, before, beforeSt)
	return rpc.StatusSuccess
}

// removeCommon backs REMOVE and RMDIR, which differ only in which driver call
// they make and which type they insist on.
func (s *Server) removeCommon(c *rpc.Call, wantDir bool) rpc.Status {
	e, dir, dirObj, full, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	before, st := s.mutablePrologue(c, e, dir, dirObj)
	if st != StatusOK {
		wccFail(c.Res, st, before, StatusOK)
		return rpc.StatusSuccess
	}
	target, targetSt := s.attrFor(e, full)
	if targetSt != StatusOK {
		wccFail(c.Res, targetSt, before, StatusOK)
		return rpc.StatusSuccess
	}
	isDir := target.ftype == ftypeDir
	if wantDir && !isDir {
		wccFail(c.Res, StatusNotDir, before, StatusOK)
		return rpc.StatusSuccess
	}
	if !wantDir && isDir {
		wccFail(c.Res, StatusIsDir, before, StatusOK)
		return rpc.StatusSuccess
	}
	var err error
	if wantDir {
		// RMDIR must refuse a non-empty directory. Several drivers'
		// DeleteDir remove the contents recursively, which would turn one
		// rmdir into a silent recursive delete, so emptiness is checked
		// here rather than trusted to the driver.
		names, listSt := s.listDir(e, full)
		if listSt != StatusOK {
			wccFail(c.Res, listSt, before, StatusOK)
			return rpc.StatusSuccess
		}
		if len(names) > 0 {
			wccFail(c.Res, StatusNotEmpty, before, StatusOK)
			return rpc.StatusSuccess
		}
		err = e.fs.DeleteDir(full)
	} else {
		err = e.fs.DeleteFile(full)
	}
	if err != nil {
		wccFail(c.Res, statusFor(err, StatusIO), before, StatusOK)
		return rpc.StatusSuccess
	}
	s.handles.gens.forget(e.id, e.tok, full)
	after, afterSt := s.attrFor(e, dir)
	c.Res.Uint32(uint32(StatusOK))
	encodeWcc(c.Res, before, true, after, afterSt)
	return rpc.StatusSuccess
}

// REMOVE (RFC 1813 §3.12).
func (s *Server) procRemove(c *rpc.Call) rpc.Status { return s.removeCommon(c, false) }

// RMDIR (RFC 1813 §3.13).
func (s *Server) procRmdir(c *rpc.Call) rpc.Status { return s.removeCommon(c, true) }

// RENAME (RFC 1813 §3.14).
func (s *Server) procRename(c *rpc.Call) rpc.Status {
	fromE, fromDir, fromObj, fromFull, st, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	toE, toDir, toObj, toFull, st2, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK || st2 != StatusOK {
		bad := st
		if bad == StatusOK {
			bad = st2
		}
		c.Res.Uint32(uint32(bad))
		encodeWcc(c.Res, fattr{}, false, fattr{}, bad)
		encodeWcc(c.Res, fattr{}, false, fattr{}, bad)
		return rpc.StatusSuccess
	}
	renameFail := func(st Status, a, b fattr, aSt, bSt Status) rpc.Status {
		c.Res.Uint32(uint32(st))
		encodeWcc(c.Res, fattr{}, false, a, aSt)
		encodeWcc(c.Res, fattr{}, false, b, bSt)
		return rpc.StatusSuccess
	}
	if fromE != toE {
		// NFSv3 has no cross-filesystem rename; XDEV is what a client
		// expects and what makes `mv` fall back to copy-and-delete.
		return renameFail(StatusXDev, fattr{}, fattr{}, StatusNoEnt, StatusNoEnt)
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	fromBefore, st, allowed := s.mutableCheck(fromE, c, fromDir, fromObj)
	if st != StatusOK {
		c.Reached = allowed
		return renameFail(st, fromBefore, fattr{}, StatusOK, StatusNoEnt)
	}
	toBefore, toBeforeSt := s.attrOf(toE, toDir, toObj)
	if toBeforeSt == StatusStale {
		// An answer about the to-directory is not about the keyed object: the
		// call stays unmarked.
		return renameFail(StatusStale, fromBefore, fattr{}, StatusOK, StatusNoEnt)
	}
	// Both handles are resolved and the permission held: from here on an
	// answer is about the object.
	c.Reached = true
	// Whether the moved object is a directory decides how its handles follow it.
	moved, movedSt := s.attrFor(fromE, fromFull)
	if movedSt != StatusOK {
		// The object cannot be read now (a transient identity error, or any
		// other refusal): renaming it would move its rows without knowing what
		// it is, and its handle would be STALE while the object lives. The
		// client retries (or, past the window, gets the I/O error).
		return renameFail(movedSt, fromBefore, toBefore, StatusOK, toBeforeSt)
	}
	// The identity of the moved object carries the server generation unless the
	// driver gives one for this very object: an Identifier that answers
	// ErrUnsupported falls back to the generation table (see objectOf).
	usesGens := true
	if id, ok := fromE.fs.(Identifier); ok {
		_, _, ierr := id.Identity(fromFull)
		usesGens = errors.Is(ierr, errors.ErrUnsupported)
	}
	if err := fromE.fs.Rename(fromFull, toFull); err != nil {
		return renameFail(statusFor(err, StatusIO), fromBefore, toBefore, StatusOK, toBeforeSt)
	}
	s.handles.rename(fromE.id, fromE.tok, fromFull, toFull, movedSt == StatusOK && moved.ftype == ftypeDir, moved.obj, true, usesGens)
	fromAfter, fromAfterSt := s.attrFor(fromE, fromDir)
	toAfter, toAfterSt := s.attrFor(toE, toDir)
	c.Res.Uint32(uint32(StatusOK))
	encodeWcc(c.Res, fromBefore, true, fromAfter, fromAfterSt)
	encodeWcc(c.Res, toBefore, toBeforeSt == StatusOK, toAfter, toAfterSt)
	return rpc.StatusSuccess
}

// LINK (RFC 1813 §3.15).
func (s *Server) procLink(c *rpc.Call) rpc.Status {
	e, path, srcObj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	linkE, linkDir, linkDirObj, linkFull, st2, garbage := s.dirOpArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK || st2 != StatusOK {
		bad := st
		if bad == StatusOK {
			bad = st2
		}
		c.Res.Uint32(uint32(bad))
		c.Res.Bool(false)
		encodeWcc(c.Res, fattr{}, false, fattr{}, bad)
		return rpc.StatusSuccess
	}
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	obj, objSt := s.attrOf(e, path, srcObj)
	before, st, allowed := s.mutableCheck(linkE, c, linkDir, linkDirObj)
	linkFailure := func(st Status) rpc.Status {
		c.Res.Uint32(uint32(st))
		encodePostOp(c.Res, obj, objSt)
		encodeWcc(c.Res, fattr{}, false, before, StatusOK)
		return rpc.StatusSuccess
	}
	if st != StatusOK {
		// The run key is the source handle; this status is about the link
		// directory, and who (see callWindowKey) holds that handle and the name.
		c.Reached = allowed
		return linkFailure(st)
	}
	// The source handle and a cross-export link are about the caller's other
	// handle, not the keyed one: those answers leave the call unmarked.
	if objSt != StatusOK {
		return linkFailure(objSt)
	}
	if e != linkE {
		return linkFailure(StatusXDev)
	}
	c.Reached = true
	hl, ok := e.fs.(filesystem.HardLinker)
	if !ok {
		return linkFailure(StatusNotSupp)
	}
	if err := hl.Link(path, linkFull); err != nil {
		return linkFailure(statusFor(err, StatusIO))
	}
	s.handles.gens.forget(e.id, e.tok, linkFull)
	obj, objSt = s.attrFor(e, path)
	after, afterSt := s.attrFor(linkE, linkDir)
	c.Res.Uint32(uint32(StatusOK))
	encodePostOp(c.Res, obj, objSt)
	encodeWcc(c.Res, before, true, after, afterSt)
	return rpc.StatusSuccess
}

// COMMIT (RFC 1813 §3.21).
//
// Every WRITE this server accepts is already FILE_SYNC by the time it is
// acknowledged, so COMMIT has nothing to flush and answers OK. It is still
// implemented rather than left PROC_UNAVAIL: a client that cannot commit will
// keep retrying and never consider a file durable.
func (s *Server) procCommit(c *rpc.Call) rpc.Status {
	e, path, obj, st, garbage := s.fhArg(c)
	if garbage {
		return rpc.StatusGarbageArgs
	}
	if _, err := c.Args.Uint64(); err != nil {
		return rpc.StatusGarbageArgs
	}
	if _, err := c.Args.Uint32(); err != nil {
		return rpc.StatusGarbageArgs
	}
	if st != StatusOK {
		wccFail(c.Res, st, fattr{}, st)
		return rpc.StatusSuccess
	}
	s.lockFS(c)
	a, aSt := s.attrOf(e, path, obj)
	allowed := s.mayWrite(c, e)
	// Only a caller that may write has its answer count: a read-only caller
	// gets OK without a Sync, which says nothing about the object's medium.
	c.Reached = allowed
	var syncErr error
	if vs, ok := e.fs.(volumeSyncer); ok && aSt == StatusOK && allowed {
		// What an UNSTABLE WRITE left in the driver (see procWrite) goes to the
		// medium now: a client that was told "committed" must be right.
		syncErr = vs.Sync()
		if syncErr != nil {
			// The verifier changes before the lock is released: a COMMIT
			// that takes the lock next must not answer OK with the old
			// verifier over the very writes this Sync just lost.
			s.writeLost()
		}
	}
	s.unlockFS(c)
	if aSt != StatusOK {
		wccFail(c.Res, aSt, fattr{}, aSt)
		return rpc.StatusSuccess
	}
	if syncErr != nil {
		wccFail(c.Res, StatusIO, a, StatusOK)
		return rpc.StatusSuccess
	}
	c.Res.Uint32(uint32(StatusOK))
	encodeWcc(c.Res, a, true, a, StatusOK)
	c.Res.Fixed(s.writeVerf())
	return rpc.StatusSuccess
}
