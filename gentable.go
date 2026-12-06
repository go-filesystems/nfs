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
type genTable struct {
	mu   sync.Mutex
	salt uint64
	seq  uint64
	max  int
	ex   map[uint64]*genExport
	// fsys is the filesystem each export id was last bound to; see bind.
	fsys map[uint64]filesystem.Filesystem

	// visited counts the entries a RENAME of a directory looked at, so a test
	// can assert the work is bounded by the subtree and not by the table.
	visited uint64
}

// genExport is the table of one export. under maps every ancestor directory of
// a stored path to the stored paths below it, so a directory RENAME finds its
// subtree without a scan of the table.
type genExport struct {
	epoch uint64
	m     map[string]uint64
	under map[string]map[string]struct{}
}

const genTop = 1 << 63

func (t *genTable) init(salt uint64) {
	t.salt = salt
	t.max = maxGens
}

// base is the generation of a path the server never changed.
func (t *genTable) base(export uint64, x *genExport) uint64 {
	var ep uint64
	if x != nil {
		ep = x.epoch
	}
	h := (export ^ ep*0x9E3779B97F4A7C15) * 0xC2B2AE3D27D4EB4F
	return (t.salt ^ h ^ h>>29) | genTop
}

// fresh draws a value no path has had in this Server.
func (t *genTable) fresh() uint64 {
	t.seq++
	return (t.salt + t.seq) &^ genTop
}

// get returns the generation of a path, as it goes into an object id. It never
// stores anything.
func (t *genTable) get(export uint64, path string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.ex[export]
	if x != nil {
		if v, ok := x.m[path]; ok {
			return v
		}
	}
	return t.base(export, x)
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
func (t *genTable) bind(export uint64, fsys filesystem.Filesystem) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if prev, ok := t.fsys[export]; ok && !sameFS(prev, fsys) {
		x := t.of(export)
		x.epoch++
		clear(x.m)
		clear(x.under)
	}
	if t.fsys == nil {
		t.fsys = make(map[uint64]filesystem.Filesystem)
	}
	t.fsys[export] = fsys
}

// sameFS compares two filesystem values; a dynamic type that is not comparable
// would panic, and answers "different" (fail closed) instead.
func sameFS(a, b filesystem.Filesystem) (same bool) {
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// room makes space for n more entries, or fails the whole export closed.
func (x *genExport) room(n, max int) {
	if len(x.m)+n > max {
		x.epoch++
		clear(x.m)
		clear(x.under)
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

// forget gives a path a value no object has had: whatever the server creates
// or removes there next is not what an earlier handle named.
func (t *genTable) forget(export uint64, path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.of(export)
	x.room(1, t.max)
	x.put(path, t.fresh())
}

// move follows an object across a RENAME of from to to: what was at to is
// gone, and the generation of the moved object (of everything under it when
// dir) goes with it, so its handles stay valid; from gets a fresh one. The
// handles of what was at to are dropped by the handle table, which unlinks the
// rows of the replaced object, and a directory can replace only an empty one.
// A directory is moved through the ancestor index, so the work is the size of
// its subtree.
func (t *genTable) move(export uint64, from, to string, dir bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x := t.of(export)
	x.room(2, t.max)
	baseG := t.base(export, x)
	type moved struct {
		path string
		v    uint64
	}
	var carry []moved
	take := func(p string) {
		if v, ok := x.m[p]; ok {
			carry = append(carry, moved{p, v})
		}
	}
	var drop []string
	if dir {
		for p := range x.under[to] {
			t.visited++
			drop = append(drop, p)
		}
		for p := range x.under[from] {
			t.visited++
			take(p)
		}
	}
	fromV, fromOK := x.m[from]
	if !fromOK {
		fromV = baseG
	}
	for _, p := range drop {
		x.del(p)
	}
	for _, c := range carry {
		x.del(c.path)
	}
	x.del(to)
	if fromV != baseG {
		x.put(to, fromV)
	}
	for _, c := range carry {
		x.put(to+c.path[len(from):], c.v)
	}
	x.put(from, t.fresh())
}
