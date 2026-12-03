// Package chaos is the data-integrity and chaos harness of go-filesystems/nfs.
//
// It lives in its own module so the core module's 100% coverage gate and its
// dependency set are untouched. See README.md for the invariants (I1..I6), the
// oracles, the fault matrix and the known-failure list.
package chaos

import (
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	nfs "github.com/go-filesystems/nfs"
	"github.com/go-filesystems/osfs"

	"github.com/go-filesystems/nfs/chaos/internal/faultfs"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// strict is CHAOS_STRICT=1: known baseline failures are NOT skipped but fail,
// which is how the baseline table is produced and how a fix is proven.
func strict() bool { return os.Getenv("CHAOS_STRICT") == "1" }

// long is CHAOS_LONG=1: the nightly sizes instead of the CI sizes.
func long() bool { return os.Getenv("CHAOS_LONG") == "1" }

// size picks the CI or the long value.
func size(ci, nightly int) int {
	if long() {
		return nightly
	}
	return ci
}

// knownIssues lists the baseline failures of the CURRENT server. Each entry
// names its tracker issue. A listed invariant that stops failing makes its test
// fail ("remove it from the list"), so the list cannot rot, and a failure that
// is not listed fails outright: nothing is weakened silently.
//
// Entries are per SUB-CASE ("<invariant>/<operation>/<kind>"), never per
// invariant: a new failing sub-case of an invariant that already has a known
// failure must go red, so each known failure is listed by name.
var knownIssues = knownFor("go-filesystems/nfs#57",
	"I2-verifier-after-error/writeat",
	"I2-verifier-after-error/sync",
	"I2-verifier-after-error/close",
).merge(knownFor("go-filesystems/nfs#56",
	"I5-dup-sequential/CREATE/reply",
	"I5-dup-sequential/MKDIR/reply",
	"I5-dup-sequential/SYMLINK/reply",
	"I5-dup-sequential/LINK/reply",
	"I5-dup-sequential/REMOVE/reply",
	"I5-dup-sequential/RMDIR/reply",
	"I5-dup-sequential/RENAME/reply",
	"I5-dup-sequential/SETATTR size/reply",
	"I5-dup-sequential/SETATTR size/clobber",
	"I5-dup-sequential/WRITE/reply",
	"I5-dup-sequential/WRITE/clobber",
	"I5-dup-inprogress/CREATE/same connection/identical",
	"I5-dup-inprogress/CREATE/second connection/identical",
	"I5-dup-inprogress/REMOVE/same connection/identical",
	"I5-dup-inprogress/REMOVE/second connection/identical",
	"I5-dup-inprogress/RENAME/same connection/ran-once",
	"I5-dup-inprogress/RENAME/same connection/identical",
	"I5-dup-inprogress/RENAME/second connection/ran-once",
	"I5-dup-inprogress/RENAME/second connection/identical",
	"I5-dup-inprogress/WRITE extending/same connection/ran-once",
	"I5-dup-inprogress/WRITE extending/same connection/identical",
	"I5-dup-inprogress/WRITE extending/second connection/ran-once",
	"I5-dup-inprogress/WRITE extending/second connection/identical",
	"I5-dup-inprogress/SETATTR size/same connection/ran-once",
	"I5-dup-inprogress/SETATTR size/same connection/identical",
	"I5-dup-inprogress/SETATTR size/second connection/ran-once",
	"I5-dup-inprogress/SETATTR size/second connection/identical",
))

type known map[string]string

func knownFor(issue string, ids ...string) known {
	k := known{}
	for _, id := range ids {
		k[id] = issue
	}
	return k
}

func (k known) merge(o known) known {
	for id, issue := range o {
		k[id] = issue
	}
	return k
}

var (
	tableMu sync.Mutex
	table   = map[string]string{}
)

func record(id, verdict string) {
	tableMu.Lock()
	table[id] = verdict
	tableMu.Unlock()
	if p := os.Getenv("CHAOS_REPORT"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintf(f, "%s\t%s\n", id, verdict)
			f.Close()
		}
	}
}

// check is how every invariant reports. violated says whether the invariant
// was broken; detail describes how.
func check(t *testing.T, id string, violated bool, detail string) {
	t.Helper()
	issue, known := knownIssues[id]
	switch {
	case !violated && !known:
		record(id, "pass")
	case !violated && known:
		record(id, "pass (known failure FIXED)")
		t.Errorf("%s no longer fails; remove it from knownIssues (%s)", id, issue)
	case violated && known && !strict():
		record(id, "FAIL known "+issue)
		t.Skipf("KNOWN BASELINE FAILURE %s (%s): %s", id, issue, detail)
	default:
		record(id, "FAIL")
		t.Errorf("%s violated: %s", id, detail)
	}
}

// checkSubs reports every sub-case of an invariant on its own: universe lists
// all the sub-cases the test judged, bad maps the violated ones to a detail.
// Each is a subtest keyed "<id>/<sub-case>" in knownIssues, so a NEW failing
// sub-case goes red even when its invariant already has a known failure, and a
// known sub-case that starts to pass is reported until it is removed.
func checkSubs(t *testing.T, id string, universe []string, bad map[string]string) {
	t.Helper()
	for _, u := range universe {
		t.Run(u, func(t *testing.T) {
			d, violated := bad[u]
			check(t, id+"/"+u, violated, d)
		})
	}
	for u := range bad {
		found := false
		for _, v := range universe {
			found = found || v == u
		}
		if !found {
			t.Errorf("%s: violation %q is outside the judged sub-cases", id, u)
		}
	}
}

// env is one server over a host directory, optionally with fault injection.
type env struct {
	t    *testing.T
	dir  string
	ffs  *faultfs.FS
	syn  *faultfs.Synced // non-nil: the server exports it (no OpenFile, volume Sync)
	key  []byte
	srv  *nfs.Server
	addr string
}

func newEnv(t *testing.T) *env { return newEnvMode(t, false) }

// newSyncedEnv is a server over a driver with no random-access file and a
// volume Sync: its WRITEs take the whole-file fallback and can be UNSTABLE, and
// COMMIT syncs. Nothing else reaches that code (see faultfs.Synced).
func newSyncedEnv(t *testing.T) *env { return newEnvMode(t, true) }

func newEnvMode(t *testing.T, synced bool) *env {
	t.Helper()
	dir := t.TempDir()
	inner, err := osfs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inner.Close() })
	key, err := nfs.NewHandleKey()
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: dir, ffs: faultfs.New(inner, nil), key: key}
	if synced {
		e.syn = faultfs.NewSynced(e.ffs)
	}
	e.start()
	t.Cleanup(func() { e.stop() })
	return e
}

func (e *env) start() {
	e.t.Helper()
	srv, err := nfs.New()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := srv.SetHandleKey(e.key); err != nil {
		e.t.Fatal(err)
	}
	var exp filesystem.Filesystem = e.ffs
	if e.syn != nil {
		exp = e.syn
	}
	if err := srv.Export("/", exp, nfs.ReadWrite()); err != nil {
		e.t.Fatal(err)
	}
	listen := "127.0.0.1:0"
	if e.addr != "" {
		listen = e.addr
	}
	var ln net.Listener
	for i := 0; i < 50; i++ {
		ln, err = net.Listen("tcp", listen)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	e.srv = srv
	go srv.Serve(ln)
}

func (e *env) stop() {
	if e.srv != nil {
		e.srv.Close()
		e.srv = nil
	}
}

// restart replaces the server by a new one over the same directory and key (a
// server restart: new boot-time state, same handles).
func (e *env) restart() {
	e.t.Helper()
	e.stop()
	e.start()
}

// client returns a retrying client for addr (the server or a proxy) and its
// root handle.
func (e *env) client(addr string) (*nfsclient.Client, nfsclient.FH) {
	e.t.Helper()
	cl := nfsclient.New(addr)
	e.t.Cleanup(cl.Close)
	root, err := cl.Mount("/")
	if err != nil {
		e.t.Fatalf("mount: %v", err)
	}
	return cl, root
}
