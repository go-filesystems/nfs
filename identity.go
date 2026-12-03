package nfs

import (
	"encoding/binary"
	"hash/maphash"
	"sync"

	filesystem "github.com/go-filesystems/interface"
)

// # Object identity
//
// A file handle names an OBJECT, not a path (RFC 1813 §2.5: it is "the file
// handle ... the server's unique identifier of a file", and a handle whose
// file no longer exists is NFS3ERR_STALE, §2.6). The path id in a handle only
// finds where the object is expected to be; the object id is what is compared
// with whatever is there, in every procedure, under the filesystem lock. The
// same split is made by Linux's exportfs (a FILEID_INO32_GEN handle carries an
// inode number and a generation, and a generation that differs from the
// inode's is -ESTALE; see ext2_nfs_get_inode) and by NFS-Ganesha's VFS layer
// (open_by_handle_at's ENOENT is ESTALE).
//
// The object id is 16 bytes, an inode and a generation, taken from the best
// source the driver has:
//
//  1. [Identifier], which a driver implements when it knows its own
//     generation (ext2/3/4 keep one in the inode).
//  2. The Stat inode with the birth time of [filesystem.TimesReader], when the
//     driver reports both. An inode alone is not enough: a freed inode number
//     is the first one reused, which is exactly the case a handle must not
//     survive.
//  3. Otherwise a generation this server keeps itself, per path: see
//     [genTable].

// Identifier is an optional capability of a [filesystem.Filesystem]: the
// identity of the object at a path, as the driver knows it.
//
// ino is the object's inode number (or the nearest thing the format has) and
// gen its generation: a number that differs whenever the same ino is given to
// another object, such as ext4's i_generation. ok is false when the driver
// cannot say for this path, and the server then falls back to the birth time
// and finally to its own per-path generation.
//
// The pair must be equal for as long as the object lives, across renames and
// writes, and differ between an object and any object created after it was
// deleted. It is called under the server's filesystem lock, like every other
// driver call.
type Identifier interface {
	Identity(path string) (ino, gen uint64, ok bool)
}

// objIDSize is the width of the object id: an inode and a generation.
const objIDSize = 16

// objID is the identity of one object; see the comment above.
type objID [objIDSize]byte

func mkObjID(ino, gen uint64) objID {
	var o objID
	binary.BigEndian.PutUint64(o[:8], ino)
	binary.BigEndian.PutUint64(o[8:], gen)
	return o
}

// objectOf derives the identity of the object at path from what an attribute
// lookup has in hand: its Stat, and its times when the driver gave them. It
// makes no driver call of its own unless the driver implements [Identifier].
func (s *Server) objectOf(e *export, path string, ino uint64, ft filesystem.FileTimes, haveFT bool) objID {
	if id, ok := e.fs.(Identifier); ok {
		if i, g, ok := id.Identity(path); ok {
			return mkObjID(i, g)
		}
	}
	if haveFT && ino != 0 {
		if t, ok := ft.Btime.Get(); ok {
			return mkObjID(ino, uint64(t.UnixNano()))
		}
	}
	return mkObjID(ino, s.handles.gens.get(e.id, path))
}

// attrOf is attrFor for a path a handle named: the object found there must be
// the one the handle carries, or the handle is stale.
//
// It is the one place a handle's object id is checked. It adds nothing to the
// Stat that attrFor makes: the identity is read off the same Stat and Times.
// A path with nothing at it answers NFS3ERR_STALE rather than NOENT: the
// handle named an object, and that object is gone (RFC 1813 §2.6).
//
// The caller must hold [Server.fsmu].
func (s *Server) attrOf(e *export, path string, want objID) (fattr, Status) {
	a, st := s.attrFor(e, path)
	switch {
	case st == StatusNoEnt:
		return fattr{}, StatusStale
	case st != StatusOK:
		return a, st
	case a.obj != want:
		return fattr{}, StatusStale
	}
	return a, StatusOK
}

// genBuckets is the number of generation slots: a power of two. A path hashes
// to a slot, so two paths may share one, which can only make a handle
// spuriously stale (a bump of one is a bump of the other), never wrongly valid.
const genBuckets = 1 << 16

// genTable is the server's own object generation for a driver that gives no
// identity (no [Identifier], and no inode with a birth time).
//
// The generation of a path is bumped whenever the server itself creates,
// removes or renames something at it, so a handle minted before the change no
// longer matches. Every value drawn is unique within the Server and offset by
// a salt that is random per Server, so:
//
//   - a handle fails closed after a restart: the new Server's salt differs;
//   - it cannot see a change made behind the server's back, through another
//     protocol or the host: with no identity from the driver there is nothing
//     to compare, which is why a driver should implement [Identifier] or
//     report a birth time.
//
// The table is allocated on first use, so a driver with identity never pays
// for it.
type genTable struct {
	mu   sync.Mutex
	salt uint64
	seed maphash.Seed
	seq  uint64
	g    []uint64
}

func (t *genTable) init(salt uint64) {
	t.salt = salt
	t.seed = maphash.MakeSeed()
}

func (t *genTable) slot(export uint64, path string) int {
	h := maphash.String(t.seed, path) ^ export*0x9E3779B97F4A7C15
	return int(h & (genBuckets - 1))
}

// get returns the generation of a path, as it goes into an object id.
func (t *genTable) get(export uint64, path string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.g == nil {
		t.g = make([]uint64, genBuckets)
	}
	i := t.slot(export, path)
	if t.g[i] == 0 {
		// Never seen: it gets a value of its own now, not a shared default,
		// so that carrying one object's generation onto a path (see carry)
		// can never equal the generation of the object it replaces.
		t.seq++
		t.g[i] = t.seq
	}
	return t.salt + t.g[i]
}

// bump gives a path a generation no object has had. Nothing happens until the
// table has been used: an export with identity never reaches here.
func (t *genTable) bump(export uint64, path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.g == nil {
		return
	}
	t.seq++
	t.g[t.slot(export, path)] = t.seq
}

// carry gives path the generation the object id id carries, for an object that
// a RENAME has moved there.
func (t *genTable) carry(export uint64, path string, id handleID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.g == nil {
		return
	}
	t.g[t.slot(export, path)] = binary.BigEndian.Uint64(id[pathIDSize+8:]) - t.salt
}
