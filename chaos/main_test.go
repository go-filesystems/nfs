package chaos

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	nfs "github.com/go-filesystems/nfs"
	"github.com/go-filesystems/osfs"

	"github.com/go-filesystems/nfs/chaos/internal/faultfs"
)

// Environment of the server-process mode: the test binary re-executes itself
// as a bare NFS server so a test can SIGKILL a real process. The key travels
// in a 0600 file, never in the environment.
const (
	envServerDir     = "CHAOS_SERVER_DIR"
	envServerKeyFile = "CHAOS_SERVER_KEYFILE"
	envServerSynced  = "CHAOS_SERVER_SYNCED"
	// envServerAS is an address-space limit in bytes the server process puts on
	// itself before it opens anything (`ulimit -v`).
	envServerAS = "CHAOS_SERVER_RLIMIT_AS"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(envServerDir); dir != "" {
		if err := serveForever(dir, os.Getenv(envServerKeyFile)); err != nil {
			fmt.Fprintln(os.Stderr, "chaos server:", err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// serveForever exports dir read-write on a loopback port, prints
// "ADDR <host:port>" on stdout, and serves until the process dies.
func serveForever(dir, keyFile string) error {
	if s := os.Getenv(envServerAS); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return err
		}
		if err := limitAddressSpace(n); err != nil {
			return err
		}
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	inner, err := osfs.Open(dir)
	if err != nil {
		return err
	}
	var fs filesystem.Filesystem = inner
	if os.Getenv(envServerSynced) == "1" {
		// The volume mode: no OpenFile, UNSTABLE writes, a Sync. SIGTERM is a
		// power cut: whatever was not synced is gone, then the process exits.
		syn := faultfs.NewSynced(faultfs.New(inner, nil))
		fs = syn
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		go func() {
			<-sig
			syn.Lose()
			os.Exit(0)
		}()
	}
	srv, err := nfs.New()
	if err != nil {
		return err
	}
	if err := srv.SetHandleKey(key); err != nil {
		return err
	}
	if err := srv.Export("/", fs, nfs.ReadWrite()); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	fmt.Println("ADDR", ln.Addr())
	return srv.Serve(ln)
}
