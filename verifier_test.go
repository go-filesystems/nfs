package nfs_test

import (
	"bytes"
	"testing"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/nfs"
	"github.com/go-filesystems/nfs/xdr"
)

// commitVerf sends COMMIT for the whole file and returns the write verifier
// it was answered.
func (w *wire) commitVerf(fh []byte) []byte {
	w.t.Helper()
	st, d := w.nfsCall(21, func(e *xdr.Encoder) {
		e.Opaque(fh)
		e.Uint64(0)
		e.Uint32(0)
	})
	if st != nfs.StatusOK {
		w.t.Fatalf("COMMIT = %v, want OK", st)
	}
	w.skipWcc(d)
	v, err := d.Fixed(8)
	if err != nil {
		w.t.Fatalf("COMMIT verf: %v", err)
	}
	return bytes.Clone(v)
}

// TestTheVerifierChangesAfterALostWrite: every failure that may have dropped
// data an earlier UNSTABLE WRITE left in the driver changes the write
// verifier, so a client holding that data sees a new verifier at its next
// COMMIT and sends it again (RFC 1813 §3.3.7, §3.3.21). With nothing lost the
// verifier stays the same, or every COMMIT would make the client resend.
func TestTheVerifierChangesAfterALostWrite(t *testing.T) {
	write := func(w *wire, fh []byte) nfs.Status { _, st := w.write(fh, 0, []byte("x")); return st }
	commit := func(w *wire, fh []byte) nfs.Status {
		st, _ := w.nfsCall(21, func(e *xdr.Encoder) {
			e.Opaque(fh)
			e.Uint64(0)
			e.Uint32(0)
		})
		return st
	}
	for _, tc := range []struct {
		name string
		mk   func() (fs filesystem.Filesystem, lose, mend func())
		op   func(w *wire, fh []byte) nfs.Status
	}{
		{"WriteAt fails", func() (filesystem.Filesystem, func(), func()) {
			o := &openFS{memFS: fixture(), writable: true}
			return o, func() { o.writeErr = errDriver }, func() { o.writeErr = nil }
		}, write},
		{"Sync fails", func() (filesystem.Filesystem, func(), func()) {
			o := &openFS{memFS: fixture(), writable: true}
			return o, func() { o.syncErr = errDriver }, func() { o.syncErr = nil }
		}, write},
		{"Close fails", func() (filesystem.Filesystem, func(), func()) {
			o := &openFS{memFS: fixture(), writable: true}
			return o, func() { o.closeErr = errDriver }, func() { o.closeErr = nil }
		}, write},
		{"WriteFile fails", func() (filesystem.Filesystem, func(), func()) {
			m := fixture()
			set := func(err error) {
				m.mu.Lock()
				defer m.mu.Unlock()
				if err == nil {
					delete(m.fail, "WriteFile:/hello.txt")
				} else {
					m.fail["WriteFile:/hello.txt"] = err
				}
			}
			return m, func() { set(errDriver) }, func() { set(nil) }
		}, write},
		{"the volume Sync of a FILE_SYNC WRITE fails", func() (filesystem.Filesystem, func(), func()) {
			s := &syncFS{Filesystem: fixture()}
			return s, func() { s.err = errDriver }, func() { s.err = nil }
		}, write},
		{"the Sync of a COMMIT fails", func() (filesystem.Filesystem, func(), func()) {
			s := &syncFS{Filesystem: fixture()}
			return s, func() { s.err = errDriver }, func() { s.err = nil }
		}, commit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsys, lose, mend := tc.mk()
			fh, w := exportAndLookup(t, fsys, "/hello.txt")
			before := w.commitVerf(fh)
			if again := w.commitVerf(fh); !bytes.Equal(again, before) {
				t.Fatalf("the verifier changed with nothing lost: %x then %x", before, again)
			}
			lose()
			if st := tc.op(w, fh); st != nfs.StatusIO {
				t.Fatalf("the failing call = %v, want IO", st)
			}
			mend()
			if after := w.commitVerf(fh); bytes.Equal(after, before) {
				t.Fatalf("the verifier is still %x after a write that may have lost data", before)
			}
		})
	}
}
