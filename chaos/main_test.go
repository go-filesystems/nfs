package chaos

import (
	"fmt"
	"net"
	"os"
	"testing"

	nfs "github.com/go-filesystems/nfs"
	"github.com/go-filesystems/osfs"
)

// Environment of the server-process mode: the test binary re-executes itself
// as a bare NFS server so a test can SIGKILL a real process. The key travels
// in a 0600 file, never in the environment.
const (
	envServerDir     = "CHAOS_SERVER_DIR"
	envServerKeyFile = "CHAOS_SERVER_KEYFILE"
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
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	fs, err := osfs.Open(dir)
	if err != nil {
		return err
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
