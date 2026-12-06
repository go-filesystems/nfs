package nfs

import (
	"bytes"
	"encoding/binary"
)

// HandleState is the file-handle state that outlives one [Server]: the handle
// key and the generation table (salt, sequence counter and the per-path
// generations of every export), with their own lock.
//
// Why the table and not only the key. A driver without an [Identifier] gets
// its object identity from the generation table of the Server (gentable.go).
// A handle below an export root carries the generation of its path, so a new
// Server with the same key but a fresh table answers every such handle
// NFS3ERR_STALE; and a new Server with the same salt but an EMPTY table would
// be worse, because a path REMOVEd and CREATEd again by the old Server would
// fall back to the base generation and an old handle would resolve to the new
// file, and the sequence counter would restart and repeat values. The live
// table is therefore carried over whole, and only whole.
//
// RFC 1813 §2.5 (nfs_fh3) lets a server revoke a handle at any time and asks
// NFS3ERR_STALE for a handle whose object is gone or whose access was revoked:
// that is the answer a handle outside the carried-over history still gets. A
// driver that cannot keep an identity of its own (FAT32, exFAT) can only be
// served this way inside one process; a handle does not survive a process
// restart unless the driver implements [Identifier].
//
// Share one HandleState between the successive Servers of a process with
// [Server.SetHandleState]. Two Servers may hold it at once, but they should
// not mutate at once through one export: stop the old Server before the next
// one serves. The table is bounded like the per-Server one: at most maxGens
// changed paths per export, past which only that export's handles go stale.
// Everything it holds is released with the HandleState; it keeps a reference to
// the filesystem each export id was last published with.
type HandleState struct {
	key  []byte
	gens *genTable
}

// NewHandleState draws a state around key (at least [HandleKeySize] bytes,
// copied; [NewHandleKey] draws one). The salt of its generation table is random
// and fixed for the life of the state.
func NewHandleState(key []byte) (*HandleState, error) {
	if len(key) < HandleKeySize {
		return nil, ErrHandleKey
	}
	var e [8]byte
	if _, err := randRead(e[:]); err != nil {
		return nil, err
	}
	st := &HandleState{key: bytes.Clone(key), gens: &genTable{}}
	st.gens.init(genSalt(st.key, binary.BigEndian.Uint64(e[:])))
	return st, nil
}

// newHandleStoreShared builds a store around a shared state. epoch is still
// per store: it is the WRITE/COMMIT verifier, which must change with a new
// Server.
func newHandleStoreShared(st *HandleState, epoch uint64) *handleStore {
	s := newHandleStoreWith(st.key, epoch)
	s.gens = st.gens
	return s
}
