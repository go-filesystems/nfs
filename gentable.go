package nfs

import (
	"strings"
	"sync"

	filesystem "github.com/go-filesystems/interface"
)

// maxGens bounds the generation table of ONE export: the paths the server has
// mutated, at roughly the length of a path plus 80 bytes each (the table and
// its ancestor index). Far past any set of paths a client changes at once.
const maxGens = 1 << 18

// genTable is the server's own object generation, kept per export and per
// path, for drivers that give no [Identifier].
//
// A path the server has never changed holds the export's base generation: it
// is the same for every such path, so reading a path (a LOOKUP, a READDIRPLUS,
// a GETATTR) adds nothing to the table, and a walk over a huge tree costs no
// memory and cannot change any handle. The server's own CREATE, REMOVE, RMDIR,
// SYMLINK, LINK or a RENAME over a path gives that path a fresh value (see
// forget and move); only those paths are stored. This is alias-safe because an
// object that ever sat at a path that was changed afterwards carries the old
// value, and the new value is drawn from a counter that never repeats within a
// Server and is disjoint from every base (the top bit separates them).
//
// Values are offset by a salt that is random per Server, so a handle fails
// closed after a restart: the new Server's values differ. A change made behind
// the server's back, through another protocol or the host, is seen only
// through the birth time mixed in by objectOf; with no identity from the
// driver there is nothing else to compare, which is why a driver should
// implement [Identifier].
//
// Each export has its own table and its own bound. At the bound the export's
// epoch is bumped and its table cleared: the base moves with the epoch, so
// every handle of THAT export fails closed (NFS3ERR_STALE, looked up again by
// the client) and no handle of another export is touched. The table never
// drops one entry silently, because a path that lost its entry would fall back
// to the base and could match a handle minted before the change.
//
// Every Server that uses a table holds, per export, the token it got from
// [genTable.bind]; the table honours a call only while that token is the one
// of the export's current binding. A Server whose binding is no longer current
// (the export was re-bound to another filesystem, or pruned) has no history to
// read or to extend: [Server.objectOf] answers STALE for everything it decodes,
// the root included, and [genTable.get] draws a value that never repeats, so
// "no longer current" can never be served as a fixed generation.
type genTable struct {
	mu     sync.Mutex
	salt   uint64
	seq    uint64
	tokSeq uint64
	max    int
	ex     map[uint64]*genExport

	// visited counts the entries a RENAME of a directory looked at, so a test
	// can assert the work is bounded by the subtree and not by the table.
	visited uint64
}

// genExport is the table of one export. under maps every ancestor directory of
// a stored path to the stored paths below it, so a directory RENAME finds its
// subtree without a scan of the table.
//
// bar holds the directories a RENAME has moved or vacated: every path below one
// that has no entry of its own takes a value mixed with it, so what a RENAME
// puts at a path is never taken for what stood there before, however deep.
type genExport struct {
	epoch uint64
	// tok identifies the current binding of the export to a filesystem value;
	// zero is a table that was never bound (tests, a Server without Export).
	tok   uint64
	fs    filesystem.Filesystem
	hasFS bool
	m     map[string]uint64
	under map[string]map[string]struct{}
	bar   map[string]uint64
}

const genTop = 1 << 63

func (t *genTable) init(salt uint64) {
	t.salt = salt
	t.max = maxGens
}

// base is the generation of a path the server never changed.
func (t *genTable) base(export uint64, x *genExport, tok uint64) uint64 {
	var ep uint64
	if x != nil {
		ep = x.epoch
	}
	h := (export ^ ep*0x9E3779B97F4A7C15 ^ tok*0xD6E8FEB86659FD93) * 0xC2B2AE3D27D4EB4F
	return (t.salt ^ h ^ h>>29) | genTop
}

// below is the generation of a path with no entry: the base, mixed with every
// barrier above it.
func (t *genTable) below(export uint64, x *genExport, tok uint64, path string) uint64 {
	v := t.base(export, x, tok)
	if x != nil && len(x.bar) > 0 {
		ancestors(path, func(d string) {
			if b, ok := x.bar[d]; ok {
				v = ((v ^ b) * 0x9FB21C651E98DF25) | genTop
			}
		})
	}
	return v
}

// fresh draws a value no path has had in this Server.
func (t *genTable) fresh() uint64 {
	t.seq++
	return (t.salt + t.seq) &^ genTop
}

// current reports whether tok is the current binding of the export: not
// superseded by a bind to another filesystem, not pruned. Token zero is a table
// never bound, current while no table exists for it.
func (t *genTable) current(export, tok uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.currentLocked(export, tok)
}

func (t *genTable) currentLocked(export, tok uint64) bool {
	x := t.ex[export]
	if x == nil {
		return tok == 0
	}
	return x.tok == tok
}

// get returns the generation of a path, as it goes into an object id. It never
// stores anything.
func (t *genTable) get(export, tok uint64, path string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.currentLocked(export, tok) {
		// Not the binding of this caller (superseded or pruned): there is no
		// history to read, and a stable value would match what the caller minted
		// before a change it can no longer record. A draw that never repeats
		// matches nothing. [Server.objectOf] refuses such a caller before it
		// gets here; this is the second line.
		return t.fresh()
	}
	x := t.ex[export]
	if x == nil {
		return t.base(export, nil, tok)
	}
	if v, ok := x.m[path]; ok {
		return v
	}
	return t.below(export, x, tok, path)
}

// of returns the table of an export, allocated on first mutation.
func (t *genTable) of(export uint64) *genExport {
	x := t.ex[export]
	if x == nil {
		if t.ex == nil {
			t.ex = make(map[uint64]*genExport)
		}
		x = &genExport{m: make(map[string]uint64), under: make(map[string]map[string]struct{})}
		t.ex[export] = x
	}
	return x
}

// bind records that export id now publishes fsys. An id last bound to another
// filesystem value has its epoch bumped and its table cleared, so every handle
// of that export below the root fails closed (NFS3ERR_STALE): a table that
// outlives a Server must not carry a generation from one filesystem over to
// another. Filesystem values that cannot be compared count as different.
//
// It returns the token of the binding, which the caller keeps and passes to
// every other call. Binding the same filesystem again returns the token it
// already has, so two Servers publishing one filesystem share the history; a
// different one draws a new token, and a Server holding the old one is cut off
// (see the type comment). A token is never reused, even after [genTable.prune].
func (t *genTable) bind(export uint64, fsys filesystem.Filesystem) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.of(export)
	switch {
	case x.tok == 0:
		t.tokSeq++
		x.tok = t.tokSeq
	case !sameFS(x.fs, fsys):
		x.epoch++
		clear(x.m)
		clear(x.under)
		clear(x.bar)
		t.tokSeq++
		x.tok = t.tokSeq
	}
	x.fs, x.hasFS = fsys, true
	return x.tok
}

// prune drops the table, and the reference to the filesystem, of every export
// not in keep, and reports how many it dropped. An id published again later
// gets a new token, so what any Server minted for it before is STALE.
func (t *genTable) prune(keep map[uint64]struct{}) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for id := range t.ex {
		if _, ok := keep[id]; !ok {
			delete(t.ex, id)
			n++
		}
	}
	return n
}

// sameFS compares two filesystem values; a dynamic type that is not comparable
// would panic, and answers "different" (fail closed) instead.
func sameFS(a, b filesystem.Filesystem) (same bool) {
	defer func() {
		if r := recover(); r != nil {
			logRecovered(siteSameFS, r)
			same = false
		}
	}()
	return a == b
}

// room makes space for n more entries, or fails the whole export closed.
func (x *genExport) room(n, max int) {
	if len(x.m)+len(x.bar)+n > max {
		x.epoch++
		clear(x.m)
		clear(x.under)
		clear(x.bar)
	}
}

// ancestors calls f for every directory above path, "/" included.
func ancestors(path string, f func(dir string)) {
	for p := path; p != "/" && p != ""; {
		i := strings.LastIndexByte(p, '/')
		if i <= 0 {
			f("/")
			return
		}
		p = p[:i]
		f(p)
	}
}

func (x *genExport) put(path string, v uint64) {
	if _, ok := x.m[path]; !ok {
		ancestors(path, func(d string) {
			set := x.under[d]
			if set == nil {
				set = make(map[string]struct{})
				x.under[d] = set
			}
			set[path] = struct{}{}
		})
	}
	x.m[path] = v
}

func (x *genExport) del(path string) {
	delete(x.m, path)
	ancestors(path, func(d string) {
		set := x.under[d] // nil when absent; delete and len are fine on it
		delete(set, path)
		if len(set) == 0 {
			delete(x.under, d)
		}
	})
}

// mutable returns the table a caller holding tok may change, or nil when tok is
// no longer the binding of the export. Token zero is a table never bound. The
// caller holds mu.
func (t *genTable) mutable(export, tok uint64) *genExport {
	x := t.ex[export]
	if x == nil {
		if tok != 0 {
			return nil
		}
		return t.of(export)
	}
	if x.tok != tok {
		return nil
	}
	return x
}

// forget gives a path a value no object has had: whatever the server creates
// or removes there next is not what an earlier handle named.
func (t *genTable) forget(export, tok uint64, path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.mutable(export, tok)
	if x == nil {
		return
	}
	x.room(1, t.max)
	x.put(path, t.fresh())
}

// move follows an object across a RENAME of from to to: what was at to is
// gone, and the moved object takes a value at to that nothing has had there
// (or, when it already had one of its own, keeps it); from gets a fresh one.
//
// A moved object that carried no value of its own (the base) must not arrive at
// to still carrying it: another object that never changed carries the same
// base, and an earlier handle of to would resolve to the wrong one wherever the
// rows of this Server are not at hand. Its own handles follow it through the
// rows of the handle table, which hold the identity they were minted with (see
// [handleStore.rename]).
//
// A directory is moved through the ancestor index, so the work is the size of
// its subtree, and leaves a barrier at both paths: what lies below them with no
// entry of its own takes a value mixed with the barrier.
func (t *genTable) move(export, tok uint64, from, to string, dir bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.mutable(export, tok)
	if x == nil {
		return
	}
	x.room(4, t.max)
	type moved struct {
		path string
		v    uint64
	}
	var carry []moved
	var drop []string
	if dir {
		for p := range x.under[to] {
			t.visited++
			drop = append(drop, p)
		}
		for p := range x.under[from] {
			t.visited++
			if v, ok := x.m[p]; ok {
				carry = append(carry, moved{p, v})
			}
		}
	}
	fromV, fromOK := x.m[from]
	for _, p := range drop {
		x.del(p)
	}
	for _, c := range carry {
		x.del(c.path)
	}
	x.del(to)
	if fromOK {
		x.put(to, fromV)
	} else {
		x.put(to, t.fresh())
	}
	for _, c := range carry {
		x.put(to+c.path[len(from):], c.v)
	}
	x.put(from, t.fresh())
	if dir {
		if x.bar == nil {
			x.bar = make(map[string]uint64)
		}
		x.bar[from] = t.fresh()
		x.bar[to] = t.fresh()
	}
}
