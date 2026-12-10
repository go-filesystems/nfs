//go:build unix

package chaos

import (
	"os"
	"runtime"
	"strconv"
	"testing"

	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// R1 under a hard limit: the server runs in its own process with an address
// space limit (`ulimit -v`, RLIMIT_AS), which, unlike a Go memory limit, makes
// an oversized allocation FAIL instead of merely steering the collector. A
// server that allocates what a hostile record length asks for dies here, and
// the test notices because it no longer answers.
func TestFramingBombUnderAddressSpaceLimit(t *testing.T) {
	cannot := func(reason string) {
		if os.Getenv("CHAOS_REQUIRE_LIMIT") != "" {
			t.Fatalf("CHAOS_REQUIRE_LIMIT is set but the test cannot run: %s", reason)
		}
		t.Skip(reason)
	}
	if runtime.GOOS != "linux" {
		cannot("RLIMIT_AS is enforced on linux only; the CI linux job runs this test")
	}
	if raceEnabled {
		cannot("the race detector reserves terabytes of address space, which RLIMIT_AS forbids; " +
			"the CI step that runs this test does so without -race")
	}
	const limit = 2 << 30
	cd := newCrashDir(t, false)
	// MALLOC_ARENA_MAX=1: with cgo, glibc reserves a 64 MiB malloc arena per
	// thread that calls into it, so the address space of an idle server moved
	// by hundreds of MiB with the scheduling (1.31 GiB with one arena, 1.64 to
	// 2.0 GiB without, measured), and this test failed on a 4 MiB allocation
	// with 53 MB in use. One arena makes the limit measure the server.
	srv := startServerProc(t, cd.dir, cd.keyFile, false, envServerAS+"="+strconv.Itoa(limit), "MALLOC_ARENA_MAX=1")
	cl := nfsclient.New(srv.addr)
	defer cl.Close()
	root, err := cl.Mount("/")
	if err != nil {
		t.Fatalf("a server under a %d MiB address-space limit does not even mount: %v", limit>>20, err)
	}
	_, neverRefused, idle := hostileFraming(srv.addr, size(32, 256))
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	if neverRefused != 0 {
		t.Errorf("R1: %d connections streamed 64 MiB of one record without being refused", neverRefused)
	}
	if _, err := cl.Getattr(root); err != nil {
		t.Fatalf("R1-address-space: the server did not survive hostile framing under a %d MiB limit: %v", limit>>20, err)
	}
	// Records that are never refused: full-size, stalled a byte from their
	// end, more of them than the server takes calls. Before the record budget
	// this killed the server under this limit.
	for _, c := range stalledRecords(srv.addr, stalledConns) {
		c.Close()
	}
	if _, err := cl.Getattr(root); err != nil {
		t.Fatalf("R1-address-space: the server did not survive %d stalled records under a %d MiB limit: %v", stalledConns, limit>>20, err)
	}
}
