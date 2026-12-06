package nfs

import (
	"bytes"
	"encoding/binary"

	"github.com/go-filesystems/inflight"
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
// history is therefore carried over, never started empty.
//
// A RENAME gives the path it moved an object to a generation nothing has had
// there (see [genTable.move]), so on the next Server a handle minted before it
// is NFS3ERR_STALE rather than another object of the same name; on the Server
// that did the RENAME the handle follows its object, through the rows of that
// Server. Handles of the moved subtree behave alike.
//
// RFC 1813 §2.5 (nfs_fh3) lets a server revoke a handle at any time and asks
// NFS3ERR_STALE for a handle whose object is gone or whose access was revoked:
// that is the answer a handle outside the carried-over history still gets. A
// driver that cannot keep an identity of its own (FAT32, exFAT) can only be
// served this way inside one process; a handle does not survive a process
// restart unless the driver implements [Identifier].
//
// Share one HandleState between the successive Servers of a process with
// [Server.SetHandleState]. Two Servers may hold it at once (they then share
// one filesystem lock, so no change of one is seen half done by the other), but
// when the next one publishes an export id over a DIFFERENT filesystem value,
// the old one's handles below that root go STALE at once, and what it mints
// afterwards can never resolve on the new filesystem. Stop the old Server before
// the next one serves, and call [HandleState.Prune] when shares are removed.
// The table is bounded like the per-Server one: at most maxGens changed paths
// per export, past which only that export's handles go stale.
// It keeps a reference to the filesystem each export id was last published
// with, until [HandleState.Prune] drops the exports no Server holds.
type HandleState struct {
	key  []byte
	gens *genTable
	// fsmu is the filesystem lock of every Server that shares the state: the
	// operation on the filesystem and the update of the table that records it are
	// one step, whichever Server does them.
	fsmu *inflight.FSLock
}

// Prune forgets the history, and the reference to the filesystem, of every
// export id that s does not publish, and reports how many it dropped. It is the
// way to release a share that was removed: without it a state keeps the
// filesystem of every export id it ever saw. Call it with the Server that
// holds the exports to keep (after its [Server.Export] calls); an id published
// again later is bound afresh, so what any Server minted for it before is STALE.
// A Server still serving a dropped export is no longer current: it answers
// STALE to every handle, the root included, and never reads a fresh epoch.
func (st *HandleState) Prune(s *Server) int {
	if st == nil || s == nil {
		return 0
	}
	s.mu.Lock()
	keep := make(map[uint64]struct{}, len(s.byID))
	for id := range s.byID {
		keep[id] = struct{}{}
	}
	s.mu.Unlock()
	return st.gens.prune(keep)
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
	st := &HandleState{key: bytes.Clone(key), gens: &genTable{}, fsmu: inflight.NewFSLock(false)}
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
