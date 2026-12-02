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
var knownIssues = map[string]string{
	"I2-verifier-after-error": "go-filesystems/nfs#ISSUE_I2",
	"I5-dup-sequential":       "go-filesystems/nfs#ISSUE_I5",
	"I5-dup-inprogress":       "go-filesystems/nfs#ISSUE_I5",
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

// env is one server over a host directory, optionally with fault injection.
type env struct {
	t    *testing.T
	dir  string
	ffs  *faultfs.FS
	key  []byte
	srv  *nfs.Server
	addr string
}

func newEnv(t *testing.T) *env {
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
	if err := srv.Export("/", e.ffs, nfs.ReadWrite()); err != nil {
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
