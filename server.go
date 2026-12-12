package nfs

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io/fs"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-filesystems/inflight"
	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs/rpc"
)

// Errors returned by [Server.Export].
var (
	// ErrExportPath reports an export path that is not a clean absolute
	// path.
	ErrExportPath = errors.New("nfs: export path must be a clean absolute path")
	// ErrExportExists reports a second export on the same path.
	ErrExportExists = errors.New("nfs: export path already in use")
	// ErrNilFilesystem reports Export called with no filesystem. It is
	// caught here because the alternative is a nil dereference on the first
	// client request — long after the mistake, in a connection goroutine,
	// with no recover.
	ErrNilFilesystem = errors.New("nfs: nil filesystem")
	// ErrNoExports reports Serve called with nothing exported. Starting
	// such a server would accept mounts it can only answer with errors.
	ErrNoExports = errors.New("nfs: no exports")
	// ErrServing reports a change to a server that is already running. It is
	// refused rather than applied: a client that mounted a moment earlier
	// would be on the old configuration with no way to tell.
	ErrServing = errors.New("nfs: server is already serving")
)

// export is one exported filesystem.
type export struct {
	id uint64
	// tok is the binding of the export in the generation table (see
	// [genTable.bind]); a Server whose binding was replaced is cut off.
	tok  uint64
	path string
	fs   filesystem.Filesystem
	// open is the driver's random-access capability, or nil when it has none.
	// It serves READ at an offset, and — when the File it returns is also a
	// WritableFile — WRITE at an offset too.
	open Opener
	ro   bool
	// maxFallbackRead bounds the size of a file READ may load whole through
	// ReadFile (a driver with no OpenFile). See [WithMaxFallbackRead].
	maxFallbackRead int64
	// concurrentReads lets the ReadAt of a READ run under the shared lock.
	// See [WithConcurrentReads].
	concurrentReads bool
	// pathOps makes a READ hold the lock shared from end to end. See
	// [WithConcurrentPathOps].
	pathOps bool
	// total and avail feed FSSTAT. Zero means "unknown"; see [WithCapacity].
	total, avail uint64
	// capacity, when set, is asked at every FSSTAT instead; see
	// [WithCapacityFunc].
	capacity func() (total, avail uint64)
	// allow, when set, decides per CALLER what this export permits. See
	// [AllowCall] and [AllowPrincipal].
	allow func(c *rpc.Call) (read, write bool)
	// requireTLS refuses calls that did not arrive over TLS. See [RequireTLS].
	requireTLS bool
	// ident is the export's identity, mixed into its id. See [ExportIdentity].
	ident []byte
	// lastWalk is when [Server.rediscover] last walked this export. It is
	// guarded by [Server.fsmu], which every walk holds.
	lastWalk time.Time
	// lastWalkIO is true when that walk found nothing but met an entry
	// answering I/O, so a call inside the rate limit answers I/O too, never
	// STALE. Guarded like lastWalk.
	lastWalkIO bool
	// lastWalkEvicted is the handle table's eviction count when that walk
	// ended. The cached STALE holds only while no row has been evicted since:
	// an eviction may have dropped the live handle the walk had read.
	lastWalkEvicted uint64
	// evictWalked is true when the walk at lastWalk was the one extra walk an
	// eviction is allowed to cause inside the interval; a further eviction
	// inside it answers JUKEBOX, not another walk. Guarded like lastWalk.
	evictWalked bool
}

// Server is an NFSv3 and MOUNTv3 server.
//
// The zero value is not usable; call [New].
type Server struct {
	handles *handleStore
	// verfGen counts the writes this Server may have lost (a WriteAt, Sync,
	// Close or WriteFile that failed, a volume Sync that failed). It is mixed
	// into the write verifier, so a client holding UNSTABLE data under the old
	// verifier resends it (RFC 1813 §3.3.7, §3.3.21). See [Server.writeVerf].
	verfGen atomic.Uint64
	// transient tracks how long each object has been failing to give an
	// identity. See [transientWindow].
	transient transients
	// transientStat is the same for a Stat that failed with an error nothing
	// classifies.
	transientStat transients
	// start is the timestamp reported for every file's atime/mtime/ctime
	// until a driver can report real ones. See [attrFor].
	start uint32

	// fsmu is the filesystem lock, and the driver contract made executable.
	//
	// The interface module documents exactly two things as safe for
	// concurrent use: File.ReadAt, and WritableFile.WriteAt on non-overlapping
	// ranges (interface v0.5.0). Everything else a driver does -- path calls,
	// Open, Size, Sync, Close -- is not, and two of them overlapping would
	// interleave seeks and hand each caller the other's bytes. So Lock() is
	// still the rule, and holds off everything; the one exception is the
	// ReadAt of a READ and the WriteAt of a WRITE, which hold it shared
	// (LockIO), with [github.com/go-filesystems/inflight]'s ranges keeping
	// overlapping ones apart.
	fsmu *inflight.FSLock

	// renameMu keeps a RENAME from running between a procedure's handle
	// resolution and its first use of the path; see nfsProgram.
	renameMu sync.RWMutex

	mu      sync.Mutex
	byPath  map[string]*export
	byID    map[uint64]*export
	rpcsrv  *rpc.Server
	started bool
}

// ExportOption configures one export.
type ExportOption func(*export)

// ReadWrite makes an export writable. Exports are read-only by default:
// most of what this module is pointed at is a forensic or build artefact,
// and an accidental write to one is unrecoverable.
func ReadWrite() ExportOption { return func(e *export) { e.ro = false } }

// ExportIdentity names the filesystem an export publishes, beyond its path:
// it is mixed into the export id every handle carries, so that an export
// deleted and created again under the same name, over another filesystem,
// refuses the handles of the first one (NFS3ERR_STALE, RFC 1813 §2.5) instead
// of finding in it whatever sits at the same paths.
//
// A caller that recreates exports passes a nonce drawn when the export is
// created and kept for as long as it lives, such as a per-share creation
// token; the same value must be given again to keep the handles of a
// restarted server working. It is copied. An export that gives none is
// identified by its path alone, as before. An empty id is no identity.
func ExportIdentity(id []byte) ExportOption {
	c := bytes.Clone(id)
	return func(e *export) { e.ident = c }
}

// DefaultMaxFallbackRead is the largest file a READ loads whole, through
// ReadFile, from a driver that has no OpenFile (64 MiB).
const DefaultMaxFallbackRead = 64 << 20

// WithMaxFallbackRead bounds the size of a file that READ serves by loading it
// whole, which is what a driver with no OpenFile (no random-access reader)
// forces: every READ request, even of a few bytes, reads and allocates the
// entire file under the server's lock, so a client reading a large file can
// exhaust memory and hold every other client up. A READ of a larger file
// answers NFS3ERR_IO. n == 0 is [DefaultMaxFallbackRead], n < 0 lifts the
// bound. The remedy for a large file is for the driver to implement OpenFile.
func WithMaxFallbackRead(n int64) ExportOption {
	return func(e *export) { e.maxFallbackRead = n }
}

// WithConcurrentReads lets the ReadAt of every READ on this export run beside
// other READs' (and other connections'), under a shared filesystem lock;
// everything else a READ does with the driver (stat, open, size, close) still
// holds it exclusively, as the interface documents only ReadAt as safe beside
// others. It pays when ReadAt is expensive (a driver that decodes an image),
// and costs when it is one pread: on a host directory it measured 25% slower
// over 4 and 8 connections, because the lock is taken three times instead of
// once. Off by default for that reason. READ calls of one connection are
// answered beside each other either way; this is about the driver.
func WithConcurrentReads() ExportOption {
	return func(e *export) { e.concurrentReads = true }
}

// WithConcurrentPathOps asserts that the driver of this export allows its
// read-only path calls (Stat, OpenFile, File.Size, File.Close, ReadFile) to
// run beside each other and beside File.ReadAt and WriteAt: true of a host
// directory, false of a driver with a shared cursor or cache. The interface
// documents only ReadAt and non-overlapping WriteAt as concurrent, so this
// is the embedder's word, not something the server can check.
//
// With it a READ takes the filesystem lock ONCE, shared, around the attribute
// lookup, the open, the ReadAt, the close and the post-op attributes: no
// exclusive hand-over, so READs of any connection never wait for each other
// and cost the same as under the exclusive lock when the data is cached. Every
// mutating call (WRITE's path fallback, SETATTR, REMOVE, RENAME, ...) still
// holds the lock exclusively (or, for a positional WRITE's WriteAt, shared
// with its range kept apart from READs by the dispatcher) and so never
// overlaps a READ's driver calls. It subsumes [WithConcurrentReads] on its
// export.
//
// The only exclusive step the old READ had was the driver contract, not a
// server-side cache: the handle table has its own mutex.
func WithConcurrentPathOps() ExportOption {
	return func(e *export) { e.pathOps = true }
}

// WithCapacity sets the total and available byte counts reported by FSSTAT
// (what `df` prints).
//
// It exists because [github.com/go-filesystems/interface.Filesystem] has no
// statfs operation, so this module genuinely cannot know. Rather than invent
// a plausible number — which would make `df` confidently wrong, and would
// make a client refuse a write it could actually have done — an export with
// no capacity set reports zeros, and the caller who does know (it opened the
// image, so it knows its size) can say so.
func WithCapacity(total, avail uint64) ExportOption {
	return func(e *export) { e.total, e.avail, e.capacity = total, avail, nil }
}

// WithCapacityFunc makes FSSTAT ask f for the total and available byte
// counts at every call, instead of reporting the fixed ones [WithCapacity]
// sets. It is for an export whose size or free space changes while it is
// served -- a directory of the host, a quota that is resized -- where a
// number taken once at Export goes stale with the first write.
//
// f runs on the RPC's goroutine, outside the server's lock, once per FSSTAT:
// it must be safe for concurrent use and must not block, because a client's
// `df` waits for it. A caller whose numbers are slow to obtain keeps the last
// ones it has and refreshes them elsewhere. Zero means "unknown", as for
// [WithCapacity]. Of the two options, the one given last wins; a nil f
// is the same as never giving this one.
func WithCapacityFunc(f func() (total, avail uint64)) ExportOption {
	return func(e *export) { e.capacity = f }
}

// New returns a Server with no exports.
//
// It returns an error only if the system CSPRNG is unavailable, which would
// make file handles forgeable; see handle.go.
func New() (*Server, error) {
	h, err := newHandleStore()
	if err != nil {
		return nil, err
	}
	s := &Server{
		handles: h,
		fsmu:    inflight.NewFSLock(false),
		start:   uint32(time.Now().Unix()),
		byPath:  make(map[string]*export),
		byID:    make(map[uint64]*export),
		rpcsrv:  &rpc.Server{},
	}
	s.rpcsrv.Register(s.nfsProgram())
	s.rpcsrv.Register(s.mountProgram())
	return s, nil
}

// Export publishes fsys at the given export path, which is what a client
// names in `host:/path`. Use "/" for a single-filesystem server.
func (s *Server) Export(path string, fsys filesystem.Filesystem, opts ...ExportOption) error {
	if path == "" || path[0] != '/' || path != cleanPath(path) {
		return ErrExportPath
	}
	if fsys == nil {
		return ErrNilFilesystem
	}
	e := &export{path: path, fs: fsys, open: openerFor(fsys), ro: true}
	for _, o := range opts {
		o(e)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.byPath[path]; dup {
		return ErrExportExists
	}
	e.id = s.handles.exportID(path, e.ident)
	if _, dup := s.byID[e.id]; dup {
		// Two export paths whose keyed 64-bit hashes collide. Not a thing
		// that happens, and refused if it ever does.
		return ErrExportExists
	}
	e.tok = s.handles.gens.bind(e.id, e.fs)
	s.byPath[path] = e
	s.byID[e.id] = e
	return nil
}

// SetHandleKey makes this server mint and accept file handles under key
// instead of a key of its own, drawn at [New].
//
// It is what lets a client's handles outlive the Server that minted them, but
// only those that do not depend on a generation the Server keeps in memory: the
// export roots and the files of drivers implementing [Identifier]. A program
// that replaces its Server and gives the new one the same key and the same
// export paths keeps those working: the new Server finds the path a handle
// names even if nobody has looked it up there yet (see handle.go). Every other
// handle, below a root, is NFS3ERR_STALE on the next Server (v0.17.0 to
// v0.18.2: this comment used to promise more); use [Server.SetHandleState] to
// carry the generations over. Without a key every handle is NFS3ERR_BADHANDLE
// to the next Server, which a Linux client reports as EIO on every file it has
// open.
//
// key must hold at least [HandleKeySize] bytes ([ErrHandleKey] otherwise);
// [NewHandleKey] draws one. It is copied. Keep it secret: it authenticates
// every handle, so whoever holds it can name any file of any export without a
// LOOKUP. The export gates ([RequireTLS], [AllowCall], [ReadWrite]) are still
// judged on every call.
//
// An export path is what ties a handle to an export, so the same path must
// publish the same filesystem on both Servers; a handle for a path that is
// gone is answered NFS3ERR_STALE.
//
// Call it before Serve ([ErrServing] after). Exports already added are
// re-keyed; handles minted before the call are no longer valid.
func (s *Server) SetHandleKey(key []byte) error {
	if len(key) < HandleKeySize {
		return ErrHandleKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrServing
	}
	s.rekey(newHandleStoreWith(key, s.handles.epoch))
	return nil
}

// SetHandleState makes this server mint and accept file handles under the key
// of st and keep its generation table in st, so that the next Server given the
// same st honours the handles of this one below the export roots too, with the
// history of every change this one made (see [HandleState]). The Servers of one
// state share one filesystem lock; a Server whose export id the next one binds
// to a different filesystem value is cut off below the root (STALE).
//
// Without it, [Server.SetHandleKey] alone keeps only the handles that do not
// depend on a generation of the Server: those of the export roots and of
// drivers implementing [Identifier]. Since v0.17.0 and until this method, a
// handle of any other file went NFS3ERR_STALE on the next Server (availability
// only: STALE is a fail-closed answer, and nothing resolved to another file).
//
// An export id published over a different filesystem value than the one the
// state last saw for it has its handles below the root answered STALE, so give
// [ExportIdentity] to tell apart exports of one name over different images.
//
// Call it before Serve ([ErrServing] after), instead of [Server.SetHandleKey].
// Exports already added are re-keyed; handles minted before the call are no
// longer valid. A nil st is [ErrHandleKey].
func (s *Server) SetHandleState(st *HandleState) error {
	if st == nil {
		return ErrHandleKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrServing
	}
	s.rekey(newHandleStoreShared(st, s.handles.epoch))
	// One filesystem lock for every Server of the state: the operation and the
	// update of the shared table that records it are one step.
	s.fsmu = st.fsmu
	return nil
}

// rekey installs h and re-derives the id of every export. The caller holds mu.
func (s *Server) rekey(h *handleStore) {
	s.handles = h
	s.byID = make(map[uint64]*export, len(s.byPath))
	for _, e := range s.byPath {
		e.id = h.exportID(e.path, e.ident)
		s.byID[e.id] = e
		e.tok = h.gens.bind(e.id, e.fs)
	}
}

// exportByPath looks up an export by the path a client mounted.
func (s *Server) exportByPath(p string) *export {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byPath[p]
}

// exportByID looks up the export a file handle names.
func (s *Server) exportByID(id uint64) *export {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[id]
}

// exportList returns every export, for MOUNTPROC3_EXPORT.
func (s *Server) exportList() []*export {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*export, 0, len(s.byPath))
	for _, e := range s.byPath {
		out = append(out, e)
	}
	return out
}

// Serve accepts connections on ln until [Server.Close], answering both the
// NFS and MOUNT programs on the same port. It always returns a non-nil error.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	n := len(s.byPath)
	s.started = true
	s.mu.Unlock()
	if n == 0 {
		return ErrNoExports
	}
	return s.rpcsrv.Serve(ln)
}

// ListenAndServe listens on addr and serves. Bind to loopback unless you
// have read the security note in the package documentation.
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Close stops the server and drops every client connection. It does not
// close the exported filesystems: this module did not open them, and the
// caller may still want them.
func (s *Server) Close() error { return s.rpcsrv.Close() }

// ---------------------------------------------------------------------------
// Path handling
// ---------------------------------------------------------------------------

// cleanPath normalises an absolute path: exactly one leading slash, no
// duplicate slashes, no "." or ".." components, no trailing slash except at
// the root.
//
// It is written out rather than delegated to path.Clean because a relative
// input must not be silently rooted, and because ".." must be clamped at the
// root rather than escaping it — path.Clean leaves a leading ".." in place.
func cleanPath(p string) string {
	var out []string
	for _, part := range strings.Split(p, "/") {
		switch part {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, part)
		}
	}
	return "/" + strings.Join(out, "/")
}

// parentOf returns the containing directory, clamped at the root. Clamping is
// the containment guarantee: no sequence of ".." lookups can name anything
// above the export.
func parentOf(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

// joinName resolves one directory-plus-component pair from the wire.
//
// NFSv3 never sends a path: it sends a directory handle and a single
// component, which is what keeps a server from having to trust client-side
// path parsing. The component is validated here — this is the only place
// untrusted names enter the path space.
func joinName(dir, name string) (string, Status) {
	switch name {
	case "":
		return "", StatusInval
	case ".":
		return dir, StatusOK
	case "..":
		return parentOf(dir), StatusOK
	}
	if len(name) > nameMax {
		return "", StatusNameTooLong
	}
	// A slash would let one component name a path, and a NUL would let the
	// visible name differ from the name a C caller downstream sees.
	if strings.ContainsAny(name, "/\x00") {
		return "", StatusInval
	}
	full := name
	if dir == "/" {
		full = "/" + name
	} else {
		full = dir + "/" + name
	}
	if len(full) > maxPath {
		return "", StatusNameTooLong
	}
	return full, StatusOK
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

// substringStatus maps a fragment of a driver's error text to an nfsstat3.
//
// This is a wart, and it is worth being explicit about whose wart it is:
// [github.com/go-filesystems/interface] defines no error taxonomy, so drivers
// report "not found" however they like — iso9660 has typed sentinels that do
// not wrap [io/fs.ErrNotExist], fat32 uses bare fmt.Errorf. A protocol server
// must turn those into distinct wire codes, because a client behaves very
// differently on ENOENT than on EIO.
//
// The mitigation is that this table is a *last* resort. Sentinels are tried
// first, and every procedure that can afford to establishes existence and
// type with an explicit Stat rather than inferring them from an error string.
// The real fix belongs upstream: sentinel errors in the interface module that
// every driver wraps.
var substringStatus = []struct {
	frag   string
	status Status
}{
	{"not found", StatusNoEnt},
	{"no such", StatusNoEnt},
	{"does not exist", StatusNoEnt},
	// os.Root refuses a name that leaves the root: nothing is there for the
	// export, and it is not a failure of the moment.
	{"path escapes", StatusNoEnt},
	{"not a directory", StatusNotDir},
	{"is a directory", StatusIsDir},
	{"not a regular file", StatusInval},
	{"not a symbolic link", StatusInval},
	{"not empty", StatusNotEmpty},
	{"read-only", StatusROFS},
	{"already exists", StatusExist},
	{"no space", StatusNoSpc},
	{"too many links", StatusMLink},
}

// errorText is the text of err without the words a driver or a client put
// around it: a path error, a link error or a fmt.Errorf("...%q: %w") wrapper
// carries a name a client chose in its own text, so only the innermost error of
// the chain is read (the cause, which is the one thing the driver did not
// compose from a client's name). A name such as "/not found" must not turn a
// checksum failure into NOENT. An error that wraps nothing is read whole: that
// is all the text a driver without sentinels offers, and it is the one place
// this module still reads words (see substringStatus).
//
// An error that wraps several (errors.Join, a fmt.Errorf with two %w) is not read
// as the text it composed, which carries the name too: each branch is walked to
// its own cause and the causes are read. What this cannot do, and no code here
// can: a driver that puts a client's name into a LEAF it builds itself
// (fmt.Errorf("%v: ...", name) or a bare Errorf) has made the name and the cause
// one string; the leaf is read whole, which is all the text a driver without
// sentinels offers. That is a driver bug, and the contract is pinned by
// TestErrorTextReadsALeafWhole.
//
// The walk is bounded by errorDepth, shared by every branch: a driver error whose
// Unwrap returns itself, or fans out, must not hold a request goroutine for ever.
func errorText(err error) string {
	budget := errorDepth
	return errorLeaves(err, &budget)
}

// errorLeaves is errorText with the node budget shared by every branch.
func errorLeaves(err error, budget *int) string {
	for *budget > 0 {
		*budget--
		// One layer at a time: errors.As would walk the whole chain, and a
		// chain that loops is the case this function must survive.
		if pe, ok := err.(*fs.PathError); ok {
			if pe.Err == nil {
				return ""
			}
		}
		if le, ok := err.(*os.LinkError); ok {
			if le.Err == nil {
				return ""
			}
		}
		if m, ok := err.(interface{ Unwrap() []error }); ok {
			parts := make([]string, 0, 2)
			for _, c := range m.Unwrap() {
				if c != nil {
					parts = append(parts, errorLeaves(c, budget))
				}
			}
			return strings.Join(parts, "; ")
		}
		next := errors.Unwrap(err)
		if next == nil {
			return err.Error()
		}
		err = next
	}
	// No cause within the bound: no text, so the fallback status stands.
	return ""
}

// errorDepth is how many wrappers errorText looks through.
const errorDepth = 64

// statusFor maps a driver error to an nfsstat3, using fallback when nothing
// matches.
//
// An error whose chain loops makes errors.Is below spin before errorText is
// reached (errorDepth cannot help there): a driver bug, accepted.
//
// An error whose own methods panic is a driver bug too, and it answers the
// fallback: a hollow value (an os.SyscallError or a PathError with a nil Err,
// a typed-nil *fs.PathError, an Err that is a typed-nil pointer) panics in
// Unwrap or Error, and the guards in errorLeaves cover two types by name
// only. The recover below covers every shape this function itself classifies,
// so a driver error cannot cost more than its own status THERE. It does not
// cover a call to errors.Is, errors.As or err.Error() made anywhere else on a
// driver error (procRead's EOF test, say): such a panic unwinds the procedure
// and the rpc layer answers SYSTEM_ERR, and the locks the call held are put
// back by [Server.releasing].
func statusFor(err error, fallback Status) (st Status) {
	if err == nil {
		return StatusOK
	}
	defer func() {
		if r := recover(); r != nil {
			logRecovered(siteStatusFor, r)
			st = fallback
		}
	}()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return StatusNoEnt
	case errors.Is(err, fs.ErrExist):
		return StatusExist
	case errors.Is(err, fs.ErrPermission):
		return StatusAccess
	case errors.Is(err, fs.ErrInvalid):
		return StatusInval
	case errors.Is(err, filesystem.ErrShrinkUnsupported):
		return StatusNotSupp
	case errors.Is(err, errQuota):
		return StatusDQuot
	case errors.Is(err, errNoSpace):
		return StatusNoSpc
	case errors.Is(err, errProcFiles), errors.Is(err, errProcFilesAlt), errors.Is(err, errSysFiles):
		// Descriptor exhaustion is a condition of the moment: RFC 1813 gives
		// JUKEBOX for "try again later", and no table below may turn the words
		// "too many open files" into a link count.
		return StatusJukebox
	}
	// An error that carries an errno is classified by the errno's own text; the
	// words of a driver around it (a path a client chose) decide nothing. Only
	// an error with no errno, which is all Plan 9 has, is read as text.
	text, ok := errnoText(err)
	if !ok {
		text = errorText(err)
	}
	low := strings.ToLower(text)
	for _, m := range substringStatus {
		if strings.Contains(low, m.frag) {
			return m.status
		}
	}
	return fallback
}

// SetAuthenticator makes this server accept one further credential flavour,
// which in practice means Kerberos: see
// [github.com/go-filesystems/nfs/rpcgss].
//
// Without it the server accepts AUTH_NULL and AUTH_UNIX, where a client
// asserts a uid and nothing can disagree. With it, calls carrying that
// flavour are authenticated, and [github.com/go-filesystems/nfs/rpc.Call]
// carries who the caller proved itself to be.
//
// It does NOT stop AUTH_UNIX from being accepted as well. An export that must
// refuse everything but Kerberos is a policy this module does not yet
// express, and saying so is better than implying a guarantee: a mount that
// silently fell back to AUTH_UNIX would look exactly like one that did not.
//
// Call it before Serve.
func (s *Server) SetAuthenticator(a rpc.Authenticator) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrServing
	}
	s.rpcsrv.Auth = a
	return nil
}

// authFlavor is the extra credential flavour this server accepts, if any.
// MOUNT has to announce it; see procMnt.
func (s *Server) authFlavor() (uint32, bool) {
	if s.rpcsrv.Auth == nil {
		return 0, false
	}
	return s.rpcsrv.Auth.Flavor(), true
}

// SetTLS makes this server answer the AUTH_TLS probe of RFC 9289 and upgrade
// the connection, which is what a Linux client mounting with xprtsec=tls
// expects.
//
// It does NOT make TLS required — [RequireTLS] does that, per export. And by
// itself it authenticates the MACHINE rather than the person: a certificate
// says which host is talking, not who. [Server.SetCertificatePrincipal] is
// the exception, for certificates that name a user. None of this is a
// substitute for sec=krb5 on a shared client, and the two compose — a
// Kerberos mount over TLS gets both.
//
// The server offers the ALPN protocol "sunrpc" (RFC 9289 §5.2) unless cfg
// names protocols of its own.
//
// Call it before Serve.
func (s *Server) SetTLS(cfg *tls.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrServing
	}
	s.rpcsrv.TLS = cfg
	return nil
}

// ConnLimits bounds what one client connection may hold. The zero value of
// each field means the default; a negative value means no bound.
type ConnLimits struct {
	// IdleTimeout closes a connection that has not delivered a complete RPC
	// record for this long. Default [rpc.DefaultIdleTimeout] (5 min): a
	// Linux client drops its own idle connection after five minutes and
	// reconnects on demand, so this costs a real client nothing.
	IdleTimeout time.Duration
	// HandshakeTimeout bounds the TLS handshake after STARTTLS. Default
	// [rpc.DefaultHandshakeTimeout] (30 s).
	HandshakeTimeout time.Duration
	// MaxConns caps concurrent connections; one past the cap is closed as
	// soon as it is accepted. Default [rpc.DefaultMaxConns] (1024).
	MaxConns int
	// MaxInFlight is how many RPC calls one connection may have in progress
	// at once. Default [rpc.DefaultMaxInFlight] (32); a negative value means
	// 1, the one-call-at-a-time behaviour of v0.10 and before.
	MaxInFlight int
	// MaxInFlightTotal caps the calls in progress across ALL connections.
	// Default [rpc.DefaultMaxInFlightTotal] (128). A call takes its share
	// before its record is read and gives it back when its reply is written.
	MaxInFlightTotal int
	// MaxRecordBytes caps the bytes of record buffers the calls in progress
	// hold across ALL connections. A record of up to 8 KiB (the buffer a
	// connection keeps) is not counted; once a record outgrows it, the whole
	// record is charged, those first 8 KiB included, one whole fragment at a
	// time.
	// Default [rpc.DefaultMaxRecordBytes] (160 MiB: 128 WRITEs of 1 MiB and a
	// quarter to spare); zero AND negative mean the default, there is no
	// "no bound". A record that finds no room waits, unread, and is dropped
	// with its connection at RecordTimeout. Raise it with MaxInFlightTotal.
	MaxRecordBytes int64
	// RecordTimeout bounds how long the rest of a record may take once its
	// first byte has arrived, the time a call holds its share of the budget
	// while it is being received. It also bounds how long a client may take
	// over each 64 KiB of a reply: a slow reader's reply write is cut too (the
	// whole reply has the idle timeout at the most). Negative disables it.
	// Default [rpc.DefaultRecordTimeout] (30 s).
	RecordTimeout time.Duration
}

// SetConnLimits replaces the connection limits. Every server has them —
// the defaults apply without this call — because the connection is where a
// client that has not yet proved anything can spend the server's memory and
// goroutines.
//
// Call it before Serve.
func (s *Server) SetConnLimits(l ConnLimits) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrServing
	}
	s.rpcsrv.IdleTimeout = l.IdleTimeout
	s.rpcsrv.HandshakeTimeout = l.HandshakeTimeout
	s.rpcsrv.MaxConns = l.MaxConns
	s.rpcsrv.MaxInFlight = l.MaxInFlight
	s.rpcsrv.MaxInFlightTotal = l.MaxInFlightTotal
	s.rpcsrv.MaxRecordBytes = l.MaxRecordBytes
	s.rpcsrv.RecordTimeout = l.RecordTimeout
	return nil
}

// SetErrorLog sets where the server reports what it cannot tell a client —
// a procedure that panicked, answered SYSTEM_ERR, for one. Nil means the log
// package's standard logger.
//
// The logger is shared by every Server in the process: the panics a driver's
// errors raise inside statusFor and sameFS are reported through the logger of
// the LAST SetErrorLog call of any Server, since those two have no Server in
// hand. Servers that need different logs for these reports cannot have them.
//
// Call it before Serve.
func (s *Server) SetErrorLog(l *log.Logger) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrServing
	}
	s.rpcsrv.ErrorLog = l
	// The panics statusFor and sameFS recover from have no Server in hand, so
	// they report through the process-wide logger of the last SetErrorLog.
	panicLogger.Store(l)
	return nil
}

// AllowPrincipal restricts an export to the callers a predicate accepts.
//
// It is the option that makes a restricted share servable over NFS at all.
// Without an authenticator or a certificate principal (see
// [Server.SetCertificatePrincipal]) the principal is always empty, so a predicate that
// refuses the empty string refuses everybody — which is the correct answer,
// and the reason this is safe to set unconditionally: a server that forgot to
// configure Kerberos serves nothing rather than serving everything.
//
// The predicate is called on EVERY operation, not once at mount. NFSv3 is
// stateless: there is no session to attach a decision to, a file handle is a
// bearer token that outlives any mount, and a client that keeps one across a
// change of policy would otherwise keep the access it had.
//
// It must be safe for concurrent use, and it should be cheap: it is on the
// path of every read.
//
// It is [AllowCall] reading only [rpc.Call.Principal].
func AllowPrincipal(allow func(principal string) (read, write bool)) ExportOption {
	return AllowCall(func(c *rpc.Call) (bool, bool) { return allow(c.Principal) })
}

// mayWrite reports whether this caller may change this export.
//
// Two gates, and they are not the same question: ro is a property of the
// EXPORT ("this image is served read-only"), and the predicate is a property
// of the CALLER ("this person may read but not write"). A share can be
// writable and still refuse a particular person.
func (s *Server) mayWrite(c *rpc.Call, e *export) bool {
	if e.ro {
		return false
	}
	_, w := e.permits(c)
	return w
}

// liveStatus is statusFor for a failure met while deciding whether an object is
// there. ⛔ Only the error's own identity may say "not there": errors.Is
// fs.ErrNotExist. A status that statusFor took from the WORDS of the error
// (a driver that words the client's path into its own error, a name such as
// "not found") is never NOENT here, because NOENT on a handle becomes STALE and
// a client drops a live object; it falls to fallback instead.
func liveStatus(err error, fallback Status) Status {
	st := statusFor(err, fallback)
	if st == StatusNoEnt && !errors.Is(err, fs.ErrNotExist) {
		return fallback
	}
	return st
}
