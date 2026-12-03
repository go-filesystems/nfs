package nfs_test

import (
	"testing"

	"github.com/go-filesystems/nfs"
)

// benchProc serves the fixture and returns a client with the handle of
// hello.txt, so each benchmark times one procedure on one open file.
func benchProc(b *testing.B) (*wire, []byte) {
	b.Helper()
	addr := serve(b, func(s *nfs.Server) {
		if err := s.Export("/", fixture(), nfs.ReadWrite()); err != nil {
			b.Fatal(err)
		}
	})
	w := dial(b, addr)
	fh, st := w.lookup(w.mount("/"), "hello.txt")
	if st != nfs.StatusOK {
		b.Fatalf("LOOKUP: %v", st)
	}
	return w, fh
}

func BenchmarkProcGetattr(b *testing.B) {
	w, fh := benchProc(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if st := w.getattr(fh); st != nfs.StatusOK {
			b.Fatalf("GETATTR: %v", st)
		}
	}
}

func BenchmarkProcRead(b *testing.B) {
	w, fh := benchProc(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, st := w.read(fh, 0, 5); st != nfs.StatusOK {
			b.Fatalf("READ: %v", st)
		}
	}
}

func BenchmarkProcWrite(b *testing.B) {
	w, fh := benchProc(b)
	data := []byte("hello")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, st := w.write(fh, 0, data); st != nfs.StatusOK {
			b.Fatalf("WRITE: %v", st)
		}
	}
}
