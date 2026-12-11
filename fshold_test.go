package nfs_test

import (
	"io"
	"log"
	"net"
	"os"
	"testing"
	"time"

	"github.com/go-filesystems/nfs"
	"github.com/go-filesystems/nfs/xdr"
)

// A procedure that panics while it holds the filesystem lock must not leave it
// held. The trigger is a driver whose ReadAt returns a typed-nil
// *fs.PathError: errors.Is(err, io.EOF) in procRead panics in Unwrap, outside
// statusFor's recover, with the lock taken. The rpc layer answers SYSTEM_ERR;
// before the lock was recorded on the call, every later call then blocked on
// it and Server.Close never returned.
func TestPanicInAProcedureReleasesTheFilesystemLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []nfs.ExportOption
	}{
		{"exclusive", nil},
		{"shared (WithConcurrentPathOps)", []nfs.ExportOption{nfs.WithConcurrentPathOps()}},
		{"ReadAt window (WithConcurrentReads)", []nfs.ExportOption{nfs.WithConcurrentReads()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var typedNil *os.PathError
			s, err := nfs.New()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetErrorLog(log.New(io.Discard, "", 0)); err != nil {
				t.Fatal(err)
			}
			if err := s.Export("/", &errOpenFS{memFS: fixture(), err: typedNil}, tc.opts...); err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- s.Serve(ln) }()
			addr := ln.Addr().String()

			w := dial(t, addr)
			root := w.mount("/")
			fh, _ := w.lookup(root, "hello.txt")

			args := xdr.NewEncoder(nil)
			args.Opaque(fh)
			args.Uint64(0)
			args.Uint32(8)
			r := w.callBytes(nfs.ProgramNFS, nfs.VersionNFS, 6, args.Bytes())
			if r.acceptStat != 5 { // SYSTEM_ERR
				t.Fatalf("READ with a hollow ReadAt error: accept_stat = %d, want 5 (SYSTEM_ERR)", r.acceptStat)
			}

			// A second call, from a second connection, must complete.
			done := make(chan struct{})
			go func() {
				defer close(done)
				w2 := dial(t, addr)
				g := xdr.NewEncoder(nil)
				g.Opaque(root)
				w2.callBytes(nfs.ProgramNFS, nfs.VersionNFS, 1, g.Bytes()) // GETATTR
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("GETATTR after the panic never answered: the filesystem lock was left held")
			}

			closed := make(chan struct{})
			go func() { s.Close(); <-served; close(closed) }()
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("Server.Close never returned after the panic")
			}
		})
	}
}
