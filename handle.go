package nfs

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// A file handle is the hardest design question in an NFS server, so this
// documents the choice rather than just implementing one.
//
// # The constraint
//
// NFSv3 gives the server 64 opaque bytes to name a file with. The client
// stores them, uses them for every subsequent operation, and may hand back a
// handle minted hours ago — possibly to a different server process, since
// nothing in the protocol tells a client that a server restarted. The handle
// must therefore be:
//
//  1. Opaque. It is stored in client kernels and appears in packet captures.
//     Anything encoded in it is disclosed to everyone who can see the wire.
//  2. Unforgeable. The server dereferences whatever 64 bytes arrive. If a
//     handle is a guessable index or an encoded path, a client can synthesise
//     one and reach something that was never exported.
//  3. Stable while it is valid, and *detectably* invalid otherwise. Silently
//     a stale handle must answer NFS3ERR_STALE (RFC 1813 §2.5), never resolve
//     to a different file.
//
// # What is not in it
//
// Not the path. Paths do not fit — 64 bytes is less than one deep path, let
// alone one plus a MAC — and a path in a handle leaks the tree's shape and
// naming to anyone watching the wire. Not the inode number on its own either:
// on a FAT32 image the "inode" is the first cluster, which is 0 for every empty
// file, so it is neither unique nor safe to dereference; it is only ever one
// half of the object id, beside a generation or a birth time.
//
// # What is in it: 60 bytes, four fields and a MAC
//
//	[0:4)   magic + version  — rejects a handle from another protocol/layout
//	[4:12)  export id        — which export; keyed hash of the export path
//	                           (and of the export's identity, see [ExportIdentity])
//	[12:28) path id          — keyed hash of (export id, path)
//	[28:44) object id        — the object itself: inode and generation (or birth
//	                           time), see identity.go
//	[44:60) MAC              — HMAC-SHA256 over bytes [0:44), truncated to 128 bits
//
// The path lives only in server memory, in a table the (path id, object id)
// pair indexes. The handle discloses nothing a client could read back: the
// ids are HMACs under a key the client never sees, and the object id is what
// every NFS server puts in a handle (an inode and a generation), so they
// reveal no names, no depth and no sizes.
//
// The MAC is what makes the handle safe to dereference: a handle the server
// did not mint fails in constant time and is answered NFS3ERR_BADHANDLE.
//
// # Why the ids are hashes and not a counter
//
// Up to v0.4.0 the handle carried a slot number — "the Nth path this process
// resolved" — and a random per-process key. A handle therefore meant nothing
// to any other [Server], even one in the same process serving the same
// exports; a program that rebuilds its Server on a configuration change
// turned every handle its clients held into NFS3ERR_BADHANDLE, which a Linux
// client reports as EIO on every open file.
//
// A keyed hash of the path means the same (key, export, path) is the same
// handle in every Server that holds the key. A Server that has never been
// asked about a path, and is then handed a genuine handle for it, finds the
// path again by walking the export and hashing what it sees (see
// [Server.rediscover]); after one walk every existing path is known. The key
// is random per Server unless the caller supplies one with
// [Server.SetHandleKey], and supplying the same key to the next Server — or
// to the next process — keeps the handles of the export roots and of any
// driver implementing [Identifier] working. A handle below the root of a
// driver without an identity also needs the generation table of the Server that
// minted it, which only a [HandleState] shared by both Servers carries over.
//
// # Stale, and what survives what
//
// A MAC-valid handle whose object no longer exists — deleted, replaced by a
// rename, recreated under the same name, or on an export that is gone — is
// answered NFS3ERR_STALE, which is precisely the signal RFC 1813 §2.5 designed
// for it: the client discards its cache and looks the name up again. It never
// resolves to another object: the handle carries the object's identity, and
// every procedure compares it with the identity of whatever now sits at the
// path, under the filesystem lock, in the Stat it makes anyway.
//
// An object that is renamed keeps its handle: RENAME re-points the table entry
// of the object (and of everything under a renamed directory) at the new path.
//
// A handle minted under a different key fails the MAC and is
// NFS3ERR_BADHANDLE. Without [Server.SetHandleKey] that is every handle
// after a restart. A handle of the previous layout (magic 4, which carried no
// object id) is answered NFS3ERR_STALE instead: it was minted by this very
// program before an upgrade, so it is not malformed, and STALE is the answer
// that makes a client look the name up again where BADHANDLE is an I/O error
// to it. Nothing is dereferenced for it, so it discloses no more than the
// public magic.
//
// # Growth
//
// The table holds at most maxHandles paths; past that the least recently used
// entry is evicted to make room, so a client walking a huge or hostile tree
// cannot wedge the server into refusing every new path for ever. Eviction is
// safe because a path id is a keyed hash of the path, never a counter: an
// evicted handle is not wrong, only unknown, and the next call that presents
// it takes the [Server.rediscover] route (at most one walk per export per
// rediscoverInterval) and finds it again if the path still exists. Until then
// a client holding it may see NFS3ERR_STALE.

// handleSize is the encoded length of a file handle. NFSv3 allows up to 64;
// 60 is what this layout needs, and a fixed length means a wrong length is
// itself a rejection.
const handleSize = 60

// handleMagic tags the layout. Bumping the low byte is how a layout change
// makes old handles fail closed instead of being misread; 3 was the
// slot-numbered layout up to v0.4.0, 4 the layout without an object id.
const handleMagic uint32 = 0x4E465305 // "NFS\x05"

// handleMagicV4 is the previous layout, recognised only to answer it STALE.
const handleMagicV4 uint32 = 0x4E465304

// macSize is the width of the handle MAC: HMAC-SHA256 truncated to 128 bits,
// which RFC 2104 §5 allows down to half the hash length.
const macSize = 16

// Offsets of the handle's fields.
const (
	offExport = 4
	offPath   = 12
	offObj    = 28
	offMAC    = 44
)

// HandleKeySize is the least a key given to [Server.SetHandleKey] may hold,
// and the size [NewHandleKey] draws: the full block of HMAC-SHA256.
const HandleKeySize = 32

// pathIDSize is the width of the path id: 128 bits, so that two paths
// colliding is not a thing to design around.
const pathIDSize = 16

// pathID is the keyed hash naming one path of one export.
type pathID [pathIDSize]byte

// handleID is what a handle names in the table: the path id and the object id
// together. Two handles of one path, minted for two objects that sat there one
// after the other, are two entries.
type handleID [pathIDSize + objIDSize]byte

func mkHandleID(p pathID, o objID) handleID {
	var id handleID
	copy(id[:pathIDSize], p[:])
	copy(id[pathIDSize:], o[:])
	return id
}

// maxHandles bounds the path table. One million distinct paths is far past
// any image the fleet's drivers open, and small enough that a client walking
// a hostile directory tree cannot exhaust memory.
const maxHandles = 1 << 20

// randRead is crypto/rand.Read, indirected so a test can prove the server
// refuses to start rather than mint predictable handles when the CSPRNG is
// unavailable. There is no other way to reach that branch, and it is the one
// branch where the wrong behaviour is silent.
var randRead = rand.Read

// ErrHandleKey reports a key given to [Server.SetHandleKey] shorter than
// [HandleKeySize].
var ErrHandleKey = errors.New("nfs: a handle key must hold at least 32 bytes")

// NewHandleKey draws a key for [Server.SetHandleKey] from the system CSPRNG.
//
// Keep it as secret as a password: whoever holds it can mint a handle for
// any path of any export, bypassing LOOKUP and the directory permissions
// along the way (the export's own gates — [RequireTLS], [AllowCall] — still
// apply on every call).
func NewHandleKey() ([]byte, error) {
	key := make([]byte, HandleKeySize)
	if _, err := randRead(key); err != nil {
		return nil, err
	}
	return key, nil
}

// handleKey identifies a file: which export, and the cleaned absolute path
// inside it.
type handleKey struct {
	export uint64
	path   string
}

// handleStore mints and resolves file handles.
type handleStore struct {
	// key never changes for the life of the store.
	key []byte
	// epoch is random per store. It is no longer in the handle; it is the
	// WRITE/COMMIT verifier (see writeVerf), which must change whenever
	// unstable writes could have been lost — and a new Server is that.
	epoch uint64

	// max bounds the table; it is a field rather than the constant so the
	// overflow path can be exercised without allocating a million entries.
	max int

	// mu guards the table and its LRU order. lru's front is the most
	// recently used entry; every list element's Value is a *handleEntry.
	mu sync.Mutex
	// byID finds the row a handle names; byPath lists the rows that currently
	// name a path (a path has several while handles of objects that once sat
	// there are alive), so a RENAME of one file re-points its rows without
	// walking the table.
	byID   map[handleID]*list.Element
	byPath map[handleKey][]*list.Element
	lru    *list.List
	// evicted counts the rows dropped to make room (not those a RENAME or a
	// removal dropped): a verdict drawn from what the table held is void once
	// it moves.
	evicted atomic.Uint64

	// gens is the per-export generation of drivers that give no object
	// identity; see gentable.go.
	//
	// It is a pointer so that successive Servers can share one table through
	// a [HandleState]; a Server without one owns its own.
	gens *genTable
}

// handleEntry is one table row. k.path is where the object is NOW: a RENAME
// moves it, and the handle keeps working.
type handleEntry struct {
	id handleID
	k  handleKey
	// cur is the identity the object has NOW, once a RENAME on this Server gave
	// its path another server generation: the handle keeps the identity it was
	// minted with, and cur is what the path must show for it to still be valid.
	cur    objID
	hasCur bool
}

// obj is the identity the object must show now.
func (en *handleEntry) obj() objID {
	if en.hasCur {
		return en.cur
	}
	return objID(en.id[pathIDSize:])
}

// shifted returns o with the generation half moved from gOld to gNew.
func shifted(o objID, gOld, gNew uint64) objID {
	g := binary.BigEndian.Uint64(o[8:]) ^ gOld ^ gNew
	binary.BigEndian.PutUint64(o[8:], g)
	return o
}

// newHandleStore seeds a store from the system CSPRNG.
//
// It returns an error rather than panicking because a failed crypto/rand read
// means the handle MAC would be predictable, and a server that mints
// forgeable handles must refuse to start rather than start insecurely.
func newHandleStore() (*handleStore, error) {
	key, err := NewHandleKey()
	if err != nil {
		return nil, err
	}
	var e [8]byte
	if _, err := randRead(e[:]); err != nil {
		return nil, err
	}
	return newHandleStoreWith(key, binary.BigEndian.Uint64(e[:])), nil
}

// newHandleStoreWith builds a store around a given key. The key is copied: a
// caller that later scrubs or reuses its slice must not change this one.
func newHandleStoreWith(key []byte, epoch uint64) *handleStore {
	s := &handleStore{
		key:    bytes.Clone(key),
		epoch:  epoch,
		max:    maxHandles,
		byID:   make(map[handleID]*list.Element),
		byPath: make(map[handleKey][]*list.Element),
		lru:    list.New(),
		gens:   &genTable{},
	}
	s.gens.init(genSalt(s.key, epoch))
	return s
}

// genSalt derives the salt of a generation table from the key and a random
// epoch.
func genSalt(key []byte, epoch uint64) uint64 {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], epoch)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domainGen))
	m.Write(e[:])
	return binary.BigEndian.Uint64(m.Sum(nil))
}

// Domain labels keep the three uses of the one key apart: no export id can
// double as a path id or a handle MAC.
const (
	domainExport = "nfs export id\x00"
	domainPath   = "nfs path id\x00"
	domainHandle = "nfs handle mac\x00"
	domainGen    = "nfs generation salt\x00"
)

// hmacOf computes HMAC-SHA256 under the store's key.
func (s *handleStore) hmacOf(domain string, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(domain))
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// exportID derives the id of the export published at path. It is a function
// of the key and the path only — not of the order exports were added in — so
// a Server that adds, removes or reorders exports keeps the handles of the
// ones it kept. It is also the FSINFO/GETATTR fsid.
//
// ident is the export's identity (see [ExportIdentity]): empty for an export
// that gave none, otherwise mixed in with its length, so that no (path,
// identity) pair can be spelled as another.
func (s *handleStore) exportID(path string, ident []byte) uint64 {
	if len(ident) == 0 {
		return binary.BigEndian.Uint64(s.hmacOf(domainExport, []byte(path)))
	}
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(ident)))
	return binary.BigEndian.Uint64(s.hmacOf(domainExport, n[:], ident, []byte(path)))
}

// idFor derives the path id. The export id is fixed-width and comes first,
// so no (export, path) pair can be spelled as another.
func (s *handleStore) idFor(export uint64, path string) pathID {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], export)
	var id pathID
	copy(id[:], s.hmacOf(domainPath, e[:], []byte(path)))
	return id
}

// mac computes the authenticator over the first 44 bytes of a handle.
func (s *handleStore) mac(prefix []byte) []byte {
	return s.hmacOf(domainHandle, prefix)[:macSize]
}

// unlink removes one row from every index. The caller holds mu.
func (s *handleStore) unlink(el *list.Element) {
	en := s.lru.Remove(el).(*handleEntry)
	delete(s.byID, en.id)
	s.dropPath(en.k, el)
}

// dropPath removes el from the rows listed under k. The caller holds mu.
func (s *handleStore) dropPath(k handleKey, el *list.Element) {
	rows := s.byPath[k]
	for i, r := range rows {
		if r == el {
			rows[i] = rows[len(rows)-1]
			rows[len(rows)-1] = nil
			rows = rows[:len(rows)-1]
			break
		}
	}
	if len(rows) == 0 {
		delete(s.byPath, k)
	} else {
		s.byPath[k] = rows
	}
}

// learn records an object found at a path in the table, so that its handle
// resolves, and returns its id.
func (s *handleStore) learn(export uint64, path string, obj objID) handleID {
	k := handleKey{export: export, path: path}
	id := mkHandleID(s.idFor(export, path), obj)
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.byID[id]; ok {
		s.lru.MoveToFront(el)
		if en := el.Value.(*handleEntry); en.k != k {
			s.dropPath(en.k, el)
			en.k = k
			s.byPath[k] = append(s.byPath[k], el)
		}
		return id
	}
	// max is at least 1 (see newHandleStoreWith), so Back is never nil here.
	for len(s.byID) >= s.max {
		s.unlink(s.lru.Back())
		s.evicted.Add(1)
	}
	el := s.lru.PushFront(&handleEntry{id: id, k: k})
	s.byID[id] = el
	s.byPath[k] = append(s.byPath[k], el)
	return id
}

// Handle returns the handle naming the object obj found at path within
// export, recording it so the handle resolves. The same key, export, path and
// object always yield the same bytes, in this Server and in any other holding
// the key.
func (s *handleStore) Handle(export uint64, path string, obj objID) []byte {
	id := s.learn(export, path, obj)
	h := make([]byte, handleSize)
	binary.BigEndian.PutUint32(h[0:4], handleMagic)
	binary.BigEndian.PutUint64(h[offExport:offPath], export)
	copy(h[offPath:offMAC], id[:])
	copy(h[offMAC:], s.mac(h[:offMAC]))
	return h
}

// rename follows an object across a RENAME of from to to, which the driver
// has just done: the handles of the renamed object (and, when it is a
// directory, of everything under it) now name its new path, and the handles
// of whatever sat at the destination are dropped, for that object is gone.
//
// Without it a handle for the moved object would name a path that is empty or
// holds another object, and the client holding it would get STALE for a file
// that still exists. dir says whether the moved object is a directory, which
// is what decides between the two rows that name it and a walk of the table.
//
// obj is the identity of the moved object, read BEFORE the RENAME, and haveObj
// says it was read. Only the row that carries it follows the object: a path
// can hold rows of objects that were deleted (a handle stays in the table
// until it ages out), and those are dropped, not moved, for they name nothing
// that is alive. The server generation of the path moves with the object (see
// [genTable.move]), so the moved object's own handle still matches and a dead
// one still does not. Descendants of a moved directory move with it; the
// identity compare in attrOf is what refuses the dead ones.
//
// tok is the Server's binding of the export in the generation table. track says
// the identity of an object carries the server generation (the driver gives no
// [Identifier]): the generation of a path changes with the RENAME, and every
// row that moved records the identity its object has at the new path, so that
// on THIS Server its handles still match. A Server with no rows (the next one
// sharing the state) compares the identity a handle was minted with against the
// new generation and refuses it: fail closed.
func (s *handleStore) rename(export, tok uint64, from, to string, dir bool, obj objID, haveObj, track bool) {
	if from == to {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type moved struct {
		en   *handleEntry
		from string
		to   string
		gOld uint64
	}
	var mv []moved
	move := func(el *list.Element, newPath string) {
		en := el.Value.(*handleEntry)
		if track {
			mv = append(mv, moved{en, en.k.path, newPath, s.gens.get(export, tok, en.k.path)})
		}
		s.dropPath(en.k, el)
		en.k.path = newPath
		s.byPath[en.k] = append(s.byPath[en.k], el)
	}
	// own reports whether a row at from names the moved object itself.
	own := func(el *list.Element) bool {
		return haveObj && el.Value.(*handleEntry).obj() == obj
	}
	// finish records the move in the generation table, then gives every row
	// that moved the identity its object has at the new path.
	finish := func() {
		s.gens.move(export, tok, from, to, dir)
		for _, m := range mv {
			m.en.cur = shifted(m.en.obj(), m.gOld, s.gens.get(export, tok, m.to))
			m.en.hasCur = true
		}
	}
	if !dir {
		for _, el := range slices.Clone(s.byPath[handleKey{export, to}]) {
			s.unlink(el)
		}
		for _, el := range slices.Clone(s.byPath[handleKey{export, from}]) {
			if own(el) {
				move(el, to)
			} else {
				s.unlink(el)
			}
		}
		finish()
		return
	}
	for el := s.lru.Front(); el != nil; {
		next := el.Next()
		en := el.Value.(*handleEntry)
		switch {
		case en.k.export != export:
		case within(en.k.path, to):
			s.unlink(el)
		case en.k.path == from && !own(el):
			s.unlink(el)
		case within(en.k.path, from):
			move(el, to+en.k.path[len(from):])
		}
		el = next
	}
	finish()
}

// within reports whether p is dir or lies below it.
func within(p, dir string) bool {
	return p == dir || (len(p) > len(dir) && p[len(dir)] == '/' && p[:len(dir)] == dir)
}

// Resolve validates a handle and returns what it names.
//
// The checks run cheapest-first, but the MAC is compared with [hmac.Equal]
// so a client cannot time its way to a valid authenticator. A handle that is
// malformed or not authentic is (handleKey{}, false, false): the caller
// answers NFS3ERR_BADHANDLE, and nothing on the wire tells a client which
// check failed.
//
// An AUTHENTIC handle this store has no entry for is reported stale, with
// k.export set: it was minted with this key — by this Server before the path
// went away, or by another Server sharing the key — and the caller may look
// for the path (see [Server.rediscover]) before answering NFS3ERR_STALE.
//
// obj is the object identity the handle carries; the caller compares it with
// the identity of what sits at the path, under the filesystem lock (see
// [Server.attrOf]).
//
// A handle of the previous layout is (handleKey{}, objID{}, true, false): no
// export is named, so the caller answers NFS3ERR_STALE.
func (s *handleStore) Resolve(h []byte) (k handleKey, obj objID, stale bool, ok bool) {
	if len(h) != handleSize {
		return handleKey{}, objID{}, false, false
	}
	switch binary.BigEndian.Uint32(h[0:4]) {
	case handleMagic:
	case handleMagicV4:
		return handleKey{}, objID{}, true, false
	default:
		return handleKey{}, objID{}, false, false
	}
	if !hmac.Equal(h[offMAC:], s.mac(h[:offMAC])) {
		return handleKey{}, objID{}, false, false
	}
	// Past this point the handle was minted with this key, so the remaining
	// fields are trusted inputs, not client inputs.
	export := binary.BigEndian.Uint64(h[offExport:offPath])
	id := idOf(h)
	copy(obj[:], h[offObj:offMAC])
	s.mu.Lock()
	defer s.mu.Unlock()
	el, known := s.byID[id]
	if !known || el.Value.(*handleEntry).k.export != export {
		return handleKey{export: export}, obj, true, false
	}
	s.lru.MoveToFront(el)
	en := el.Value.(*handleEntry)
	if en.hasCur {
		// The path took another generation in a RENAME this Server did: what the
		// object shows now is not what the handle was minted with.
		obj = en.cur
	}
	return en.k, obj, false, true
}

// idOf extracts the table id of a handle Resolve has authenticated.
func idOf(h []byte) handleID {
	var id handleID
	copy(id[:], h[offPath:offMAC])
	return id
}

// lookupID reports what an id names, if the table knows it.
func (s *handleStore) lookupID(id handleID) (handleKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.byID[id]
	if !ok {
		return handleKey{}, false
	}
	s.lru.MoveToFront(el)
	return el.Value.(*handleEntry).k, true
}

// fileID returns the synthetic fileid for a path (see attr.go): the top bit
// set, the rest from the path id. It is derived, not counted, so it is the
// same in every Server sharing the key — a client that saw a fileid change
// under a handle it holds would take the file for a different one. Nothing is
// recorded: a fileid is not a handle, and a table row needs the object's
// identity, which only a handle's mint has in hand.
func (s *handleStore) fileID(export uint64, path string) uint64 {
	id := s.idFor(export, path)
	return 1<<63 | binary.BigEndian.Uint64(id[:8])>>1
}

// unreadNow reports an attribute status that says the entry could not be read
// right now and is worth retrying: JUKEBOX. An entry that answers IO has failed
// for longer than [transientWindow]: it is not retried for ever (the walk ends
// in IO, rate-limited by rediscoverInterval) and it does not hold every other
// handle in JUKEBOX. It is never counted as read.
func unreadNow(st Status) bool { return st == StatusJukebox }

// unread records what a walk learned from a status other than OK. ONLY OK and
// NOENT mean the entry was read: JUKEBOX is unread right now (retry), and every
// other outcome (IO, ACCES, a listing failure, anything unknown) leaves the
// entry unread, so that a live handle behind it is never answered STALE.
func unread(st Status, transient, damaged *bool) {
	switch {
	case st == StatusOK || st == StatusNoEnt:
	case unreadNow(st):
		*transient = true
	default:
		*damaged = true
	}
}

// rediscoverInterval bounds how often unknown handles may cost a walk of one
// export. One walk records every path that exists, so a second walk soon
// after can only find what was created behind the server's back since.
const rediscoverInterval = 10 * time.Second

// rediscover looks for the path an authentic but unknown handle names, by
// walking the export and recording every path it sees.
//
// This is how a Server that shares its handle key with an earlier one (see
// [Server.SetHandleKey]) honours the handles that one minted: it has never
// been asked about those paths, but the path id is a hash of the path, so
// hashing what the export contains finds it. A whole walk is done, not one
// stopped at the first match: the client that presents one old handle holds
// dozens, and after one walk they all resolve from the table.
//
// The walk holds [Server.fsmu] — the driver is not safe for concurrent use —
// so it stalls every other call while it runs; it is bounded by maxHandles
// and by rediscoverInterval per export. Only a MAC-valid handle reaches it, so
// a client cannot trigger it with handles it made up.
//
// The object id is part of what is looked for: a path whose object is not the
// one the handle names does not match, so an old handle is not resurrected
// onto a newer object by a walk either.
//
// The answer is StatusOK with the path; StatusStale when a walk that read every
// entry found nothing; StatusJukebox when an entry could not be read right now
// (a transient identity error), in which case nothing is concluded and the walk
// is not counted against rediscoverInterval, so the retry walks again.
//
// One rule decides it, in [unread]: only OK and NOENT mean an entry (or a
// directory listing) was read. Anything else (IO, ACCES, MLINK, a failed
// listing, an unknown status) leaves a handle that may name it unproven, so the
// verdict is IO, never STALE, and rediscoverInterval rate-limits the next walk.
// The residual is documented: an entry that stays unreadable for ever means a
// gone handle never reaches STALE.
func (s *Server) rediscoverSt(e *export, id handleID) (string, Status) {
	// Callers must NOT hold fsmu: it is not re-entrant (see fhArg).
	s.fsmu.Lock()
	defer s.fsmu.Unlock()
	// A walk that finished while this call waited for the lock may already
	// have found it.
	if k, ok := s.handles.lookupID(id); ok && k.export == e.id {
		return k.path, StatusOK
	}
	now := time.Now()
	// The rate limit holds in every case. Inside the interval the last walk's
	// verdict is repeated, except that STALE is not trusted once the table has
	// evicted a row since: an eviction may have dropped the very handle that
	// walk read, and a live handle must not be told STALE for it. That one
	// verdict is re-checked by ONE more walk per interval (evictWalked); past it,
	// whatever the table does, the answer is JUKEBOX (nothing is concluded, the
	// client retries, bounded by [transients.bound]) and the next walk waits for
	// the interval. A client replaying an old handle on a full table, where every
	// mint evicts, therefore costs at most two walks per interval, never one per
	// request.
	extra := false
	if !e.lastWalk.IsZero() && now.Sub(e.lastWalk) < rediscoverInterval {
		switch {
		case e.lastWalkIO:
			return "", StatusIO
		case s.handles.evicted.Load() == e.lastWalkEvicted:
			return "", StatusStale
		case e.evictWalked:
			return "", StatusJukebox
		}
		extra = true
	}
	e.evictWalked = extra
	e.lastWalk = now
	e.lastWalkIO = false
	found := ""
	transient := false
	damaged := false
	if a, st := s.attrLive(e, "/"); st == StatusOK && s.handles.learn(e.id, "/", a.obj) == id {
		found = "/"
	} else {
		unread(st, &transient, &damaged)
	}
	// verdict is the answer for a walk that ends here.
	verdict := func() (string, Status) {
		// What the walk read is recorded whatever it returns, so the cached
		// STALE above exists only after a complete walk: a walk that found its
		// handle but left part of the export unread must not make the next
		// unknown handle STALE.
		if damaged && !transient {
			e.lastWalkIO = true
		}
		e.lastWalkEvicted = s.handles.evicted.Load()
		if transient {
			e.lastWalk = time.Time{}
		}
		switch {
		case found != "":
			return found, StatusOK
		case transient:
			// Not counted against the walk interval: the retry walks again.
			// Bounded by [transients.bound], which turns every JUKEBOX the
			// walk met (an entry's Stat or Times, a listing) into IO once
			// that object has failed for [transientWindow]; IO is damaged,
			// so the walk is rate-limited again from then on.
			return "", StatusJukebox
		}
		if damaged {
			// An entry answers I/O and may be the object itself: STALE would
			// make the client drop a live handle. lastWalk stays set.
			return "", StatusIO
		}
		// lastWalk stays set: every entry was read.
		return "", StatusStale
	}
	queue := []string{"/"}
	walked := 1
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		names, st := s.listDirWith(e, dir, liveStatus)
		if st != StatusOK {
			unread(st, &transient, &damaged)
			continue
		}
		for _, n := range names {
			full, st := joinName(dir, n)
			if st != StatusOK {
				continue
			}
			// The table evicts to make room, so a walk must stop on its own:
			// after one table's worth of paths, further learning would only
			// push out what this walk just recorded.
			if walked++; walked > s.handles.max {
				// Entries past the cut were never read: the walk proved
				// nothing about them, so it cannot conclude STALE.
				damaged = true
				return verdict()
			}
			a, st := s.attrLive(e, full)
			if st != StatusOK {
				unread(st, &transient, &damaged)
				continue
			}
			if s.handles.learn(e.id, full, a.obj) == id {
				found = full
			}
			if a.ftype == ftypeDir {
				queue = append(queue, full)
			}
		}
	}
	return verdict()
}
