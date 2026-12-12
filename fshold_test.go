package nfs_test

import (
	"io"
	"log"
	"net"
	"testing"
	"time"

	"github.com/go-filesystems/nfs"
	"github.com/go-filesystems/nfs/xdr"
)

// unwrapPanics is a driver error whose Unwrap panics, as a typed-nil
// *fs.PathError does in the field. The panic is explicit rather than a real
// nil dereference: under qemu-user (the emulated CI lanes) a nil dereference
// can be reported at a far address, which the Go runtime turns into a fatal
// "unexpected fault address" past any recover (go-filesystems/nfs#68).
type unwrapPanics struct{}

func (unwrapPanics) Error() string { return "unwrapPanics" }
func (unwrapPanics) Unwrap() error { panic("unwrapPanics: Unwrap") }

// A procedure that panics while it holds the filesystem lock must not leave it
// held. The trigger is a driver whose ReadAt returns an error whose Unwrap
// panics: errors.Is(err, io.EOF) in procRead panics outside statusFor's
// recover, with the lock taken. The rpc layer answers SYSTEM_ERR; before the
// lock was recorded on the call, every later call then blocked on it and
// Server.Close never returned.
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
			s, err := nfs.New()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetErrorLog(log.New(io.Discard, "", 0)); err != nil {
				t.Fatal(err)
			}
			if err := s.Export("/", &errOpenFS{memFS: fixture(), err: unwrapPanics{}}, tc.opts...); err != nil {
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
