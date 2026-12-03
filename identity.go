package nfs

import (
	"encoding/binary"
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
// The object id is 16 bytes, an inode and a generation:
//
//  1. A driver that implements [Identifier] supplies both, and they are used
//     as given: it is the one source that knows a true generation (ext2/3/4
//     keep one in the inode).
//  2. Any other driver gets the generation this server keeps itself, per path
//     (see [genTable]), which a CREATE, REMOVE, RMDIR, SYMLINK, LINK or a
//     RENAME over the path replaces. The birth time of
//     [filesystem.TimesReader], when the driver reports one, is mixed in, so
//     a change made behind the server's back that moves the birth time is
//     caught too. The inode is part of the id only when the driver promises
//     it is stable ([InodeStability]); a freed inode number or cluster is the
//     first one reused, and a birth time has a granule (10 ms on FAT, 2 s in
//     places), so neither alone separates an object from its successor, but
//     an alias needs the server generation to collide as well.
//
// The root of an export is the one path no NFS procedure can create or
// remove, so its generation is fixed: its handle survives a restart.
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

// InodeStability is an optional capability of a [filesystem.Filesystem]: a
// driver whose Stat inode is the same for the whole life of an object, across
// writes, truncation and renames, implements it and returns true.
//
// A driver that does not implement it (or returns false) has its inode left
// out of every object id, because the id must not change while the object
// lives. Several formats number an object by where its data starts: on FAT32
// and exFAT the inode is the first cluster, which is 0 for an empty file and
// changes when the first write allocates one, and on a truncate to zero. An
// id that included it would turn a client's own CREATE then WRITE into
// NFS3ERR_STALE.
//
// Audit of the drivers (module cache, latest release of each; Stat's inode):
//
//   - fat32 v0.15.0 fat32.go:226, exfat v0.9.0 exfat.go:225: first cluster;
//     0 when empty, changes on first write and on truncate. NOT stable.
//   - ntfs v0.5.0 ntfs.go:812-818 (in-memory records) and real_ntfs.go:1265,
//     1274: the MFT record number, fixed for the life of the file, reused
//     after deletion. Stable.
//   - hfsplus v0.20.1 hfsplus.go:644-650: the catalog node id, fixed for the
//     life of the object. Stable.
//   - ext4 v0.7.4 fs.go:242, xfs v0.5.2 fs.go:346, btrfs v0.7.1 fs.go:307:
//     the inode number, fixed for the life of the object, reused after it
//     is freed. Stable.
//   - osfs v0.4.0 osfs.go:275: the host inode, fixed; 0 where the host gives
//     none. Stable.
//   - sftp v0.15.0 and s3 v0.5.0 are servers that consume a driver's Stat;
//     they publish no inode of their own.
//
// None of these drivers implements the interface yet, so every one of them is
// treated as unstable until it does: the cost is only that the inode is not
// part of the handle, and the server generation carries the identity.
type InodeStability interface {
	StableInodes() bool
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
	if sb, ok := e.fs.(InodeStability); !ok || !sb.StableInodes() {
		ino = 0
	}
	if path == "/" {
		return mkObjID(ino, 0)
	}
	g := s.handles.gens.get(e.id, path)
	if haveFT {
		if t, ok := ft.Btime.Get(); ok {
			g ^= uint64(t.UnixNano()) * 0x9E3779B97F4A7C15
		}
	}
	return mkObjID(ino, g)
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

// maxGens bounds the generation table: one million paths, the same bound as
// the handle table (see maxHandles), at roughly the length of a path plus 40
// bytes each. Far past any directory tree a client works in at once.
const maxGens = 1 << 20

// genKey names one path of one export: the whole path, never a hash of it, so
// two paths never share a generation.
type genKey struct {
	export uint64
	path   string
}

// genTable is the server's own object generation, kept per path.
//
// The generation of a path is dropped whenever the server itself creates,
// removes or renames something at it (see forget and move), and a path with
// no entry draws a value never given before, so a handle minted before the
// change no longer matches. Every value drawn is unique within the Server and
// offset by a salt that is random per Server, so:
//
//   - a handle fails closed after a restart: the new Server's salt differs;
//   - it cannot see a change made behind the server's back, through another
//     protocol or the host, except by the birth time mixed in by objectOf:
//     with no identity from the driver there is nothing else to compare,
//     which is why a driver should implement [Identifier].
//
// The table holds at most max entries. At the bound one entry, chosen at
// random, is dropped to make room: the object it described answers
// NFS3ERR_STALE (its next lookup draws a fresh value) and no other handle is
// touched. An entry is never reused for another path, so eviction can make a
// handle stale but never make it name the wrong object. The map is allocated
// on first use, so a driver with identity never pays for it.
type genTable struct {
	mu   sync.Mutex
	salt uint64
	seq  uint64
	max  int
	m    map[genKey]uint64
}

func (t *genTable) init(salt uint64) {
	t.salt = salt
	t.max = maxGens
}

// get returns the generation of a path, as it goes into an object id.
func (t *genTable) get(export uint64, path string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := genKey{export, path}
	v, ok := t.m[k]
	if !ok {
		if t.m == nil {
			t.m = make(map[genKey]uint64)
		}
		for len(t.m) >= t.max {
			for victim := range t.m {
				delete(t.m, victim)
				break
			}
		}
		t.seq++
		v = t.seq
		t.m[k] = v
	}
	return t.salt + v
}

// forget drops the generation of a path: the next object seen there gets a
// value no object has had.
func (t *genTable) forget(export uint64, path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, genKey{export, path})
}

// move follows an object across a RENAME of from to to: what was at to is
// gone, and the generation of the moved object (of everything under it when
// dir) goes with it, so its handles stay valid; from is left with none.
func (t *genTable) move(export uint64, from, to string, dir bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !dir {
		v, ok := t.m[genKey{export, from}]
		delete(t.m, genKey{export, to})
		delete(t.m, genKey{export, from})
		if ok {
			t.m[genKey{export, to}] = v
		}
		return
	}
	type moved struct {
		path string
		v    uint64
	}
	var carry []moved
	for k, v := range t.m {
		switch {
		case k.export != export:
		case within(k.path, to):
			delete(t.m, k)
		case within(k.path, from):
			carry = append(carry, moved{k.path, v})
			delete(t.m, k)
		}
	}
	for _, c := range carry {
		t.m[genKey{export, to + c.path[len(from):]}] = c.v
	}
}
