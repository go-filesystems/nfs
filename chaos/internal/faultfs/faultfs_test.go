package faultfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/osfs"
)

func newFS(t *testing.T, d Decide) (*FS, string) {
	t.Helper()
	dir := t.TempDir()
	in, err := osfs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	return New(in, d), dir
}

func open(t *testing.T, f *FS, name string) filesystem.WritableFile {
	t.Helper()
	if err := f.WriteFile(name, []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := f.OpenFile(name)
	if err != nil {
		t.Fatal(err)
	}
	w, ok := h.(filesystem.WritableFile)
	if !ok {
		t.Fatalf("handle is %T, not writable", h)
	}
	return w
}

func content(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNoDeciderIsTransparent(t *testing.T) {
	f, dir := newFS(t, nil)
	w := open(t, f, "/a")
	if n, err := w.WriteAt([]byte("AB"), 2); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got := content(t, dir, "a"); got != "01AB456789" {
		t.Fatalf("got %q", got)
	}
	if f.Fired() != 0 {
		t.Fatal("fired without a decider")
	}
}

func TestWriteAtFailure(t *testing.T) {
	f, dir := newFS(t, Nth(OpWriteAt, 2, ErrNoSpace))
	w := open(t, f, "/a")
	if _, err := w.WriteAt([]byte("X"), 0); err != nil {
		t.Fatal("first write must pass:", err)
	}
	n, err := w.WriteAt([]byte("Y"), 1)
	if n != 0 || !errors.Is(err, ErrNoSpace) {
		t.Fatalf("second write: %d %v", n, err)
	}
	if _, err := w.WriteAt([]byte("Z"), 2); err != nil {
		t.Fatal("third write must pass:", err)
	}
	w.Close()
	if got := content(t, dir, "a"); got != "X1Z3456789" {
		t.Fatalf("got %q (the failed write must leave the file untouched)", got)
	}
	if f.Fired() != 1 {
		t.Fatalf("fired %d", f.Fired())
	}
}

func TestShortWriteLeavesAPrefix(t *testing.T) {
	f, dir := newFS(t, ShortNth(1, 3, ErrIO))
	w := open(t, f, "/a")
	n, err := w.WriteAt([]byte("ABCDEF"), 0)
	if n != 3 || !errors.Is(err, ErrIO) {
		t.Fatalf("%d %v", n, err)
	}
	w.Close()
	if got := content(t, dir, "a"); got != "ABC3456789" {
		t.Fatalf("got %q", got)
	}
	// A keep larger than the data is clamped to the data.
	f2, dir2 := newFS(t, ShortNth(1, 100, ErrIO))
	w2 := open(t, f2, "/a")
	n, err = w2.WriteAt([]byte("AB"), 0)
	if n != 2 || err == nil {
		t.Fatalf("%d %v", n, err)
	}
	w2.Close()
	if got := content(t, dir2, "a"); got != "AB23456789" {
		t.Fatalf("got %q", got)
	}
}

func TestSyncCloseTruncateFailures(t *testing.T) {
	f, _ := newFS(t, func(op Op, n, _ int) Action {
		switch op {
		case OpSync, OpClose, OpTruncate:
			return Action{Err: ErrIO, Short: -1}
		}
		return Action{Short: -1}
	})
	w := open(t, f, "/a")
	if err := w.Sync(); !errors.Is(err, ErrIO) {
		t.Fatal("sync:", err)
	}
	if err := w.Truncate(2); !errors.Is(err, ErrIO) {
		t.Fatal("truncate:", err)
	}
	if err := w.Close(); !errors.Is(err, ErrIO) {
		t.Fatal("close:", err)
	}
	if f.Fired() != 3 {
		t.Fatalf("fired %d", f.Fired())
	}
}

func TestTruncatePassesWhenNotFaulted(t *testing.T) {
	f, dir := newFS(t, nil)
	w := open(t, f, "/a")
	if err := w.Truncate(4); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if got := content(t, dir, "a"); got != "0123" {
		t.Fatalf("got %q", got)
	}
}

func TestWriteFileFaultAndShort(t *testing.T) {
	f, dir := newFS(t, func(op Op, n, sz int) Action {
		if op == OpWriteFile && n == 1 {
			return Action{Err: ErrIO, Short: 2}
		}
		return Action{Short: -1}
	})
	if err := f.WriteFile("/p", []byte("hello"), 0o644); !errors.Is(err, ErrIO) {
		t.Fatal(err)
	}
	if got := content(t, dir, "p"); got != "he" {
		t.Fatalf("short WriteFile left %q", got)
	}
	f.Set(Nth(OpWriteFile, 1, ErrIO))
	if err := f.WriteFile("/q", []byte("hello"), 0o644); !errors.Is(err, ErrIO) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "q")); err == nil {
		t.Fatal("a failed WriteFile without Short must not create the file")
	}
	// Short >= len(data) writes nothing special: the whole data is not kept.
	f.Set(func(op Op, n, sz int) Action {
		return Action{Err: ErrIO, Short: 99}
	})
	_ = f.WriteFile("/r", []byte("abc"), 0o644)
	if _, err := os.Stat(filepath.Join(dir, "r")); err == nil {
		t.Fatal("Short beyond the data must not write")
	}
}

// WriteFile and WriteAt agree: Short 0 writes nothing and leaves the file as
// it was (WriteFile used to empty it).
func TestShortZeroLeavesTheFileAsItWas(t *testing.T) {
	f, dir := newFS(t, nil)
	w := open(t, f, "/z")
	f.Set(func(Op, int, int) Action { return Action{Err: ErrIO, Short: 0} })
	if n, err := w.WriteAt([]byte("XY"), 0); n != 0 || !errors.Is(err, ErrIO) {
		t.Fatalf("WriteAt: %d, %v", n, err)
	}
	if err := f.WriteFile("/z", []byte("XY"), 0o644); !errors.Is(err, ErrIO) {
		t.Fatal(err)
	}
	if got := content(t, dir, "z"); got != "0123456789" {
		t.Fatalf("Short 0 changed the file: %q", got)
	}
}

// Set restarts the per-(op, path) numbering; Count and Fired are totals.
func TestSetRestartsNumberingAndNumberingIsPerPath(t *testing.T) {
	f, _ := newFS(t, nil)
	for _, p := range []string{"/a", "/b"} {
		if err := f.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.Set(Nth(OpWriteFile, 2, ErrIO))
	// Interleaved: the 1st call on /a and the 1st on /b pass whatever the order.
	if f.WriteFile("/a", []byte("1"), 0o644) != nil || f.WriteFile("/b", []byte("1"), 0o644) != nil {
		t.Fatal("first call on a path must pass")
	}
	if err := f.WriteFile("/b", []byte("2"), 0o644); !errors.Is(err, ErrIO) {
		t.Fatalf("2nd call on /b: %v", err)
	}
	f.Set(Nth(OpWriteFile, 1, ErrIO)) // numbering restarts
	if err := f.WriteFile("/a", []byte("3"), 0o644); !errors.Is(err, ErrIO) {
		t.Fatalf("1st call after Set: %v", err)
	}
	if f.Count(OpWriteFile) != 6 || f.Fired() != 2 {
		t.Fatalf("totals: count %d fired %d", f.Count(OpWriteFile), f.Fired())
	}
}

func TestEveryNthAndCounts(t *testing.T) {
	f, _ := newFS(t, EveryNth(OpWriteAt, 2, ErrIO))
	w := open(t, f, "/a")
	var failed int
	for i := 0; i < 6; i++ {
		if _, err := w.WriteAt([]byte("x"), int64(i)); err != nil {
			failed++
		}
	}
	if failed != 3 || f.Fired() != 3 {
		t.Fatalf("failed %d fired %d", failed, f.Fired())
	}
	if f.Count(OpWriteAt) != 6 {
		t.Fatalf("count %d", f.Count(OpWriteAt))
	}
	if f.Count(OpRename) != 0 {
		t.Fatal("an op never run has count 0")
	}
}

func TestSlowSyncDelaysOnlySync(t *testing.T) {
	f, _ := newFS(t, SlowSync(40*time.Millisecond))
	w := open(t, f, "/a")
	t0 := time.Now()
	w.WriteAt([]byte("x"), 0)
	if time.Since(t0) > 30*time.Millisecond {
		t.Fatal("WriteAt was delayed")
	}
	t0 = time.Now()
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) < 40*time.Millisecond {
		t.Fatal("Sync was not delayed")
	}
	if f.Fired() != 0 {
		t.Fatal("a delay is not a failure")
	}
}

func TestDelayOps(t *testing.T) {
	f, _ := newFS(t, DelayOps(40*time.Millisecond, OpMkDir))
	t0 := time.Now()
	if err := f.MkDir("/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) < 40*time.Millisecond {
		t.Fatal("MkDir not delayed")
	}
	t0 = time.Now()
	if err := f.DeleteDir("/d"); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 30*time.Millisecond {
		t.Fatal("DeleteDir delayed though not listed")
	}
}

func TestPathOpsCountAndFail(t *testing.T) {
	ops := map[Op]func(f *FS) error{
		OpMkDir:      func(f *FS) error { return f.MkDir("/d2", 0o755) },
		OpDeleteDir:  func(f *FS) error { return f.DeleteDir("/d1") },
		OpDeleteFile: func(f *FS) error { return f.DeleteFile("/f1") },
		OpRename:     func(f *FS) error { return f.Rename("/f1", "/f2") },
		OpSymlink:    func(f *FS) error { return f.Symlink("f1", "/s1") },
		OpLink:       func(f *FS) error { return f.Link("/f1", "/l1") },
		OpTruncPath:  func(f *FS) error { return f.Truncate("/f1", 1) },
	}
	for op, run := range ops {
		t.Run(string(op), func(t *testing.T) {
			f, dir := newFS(t, nil)
			if err := f.WriteFile("/f1", []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := f.MkDir("/d1", 0o755); err != nil {
				t.Fatal(err)
			}
			base := f.Count(op)
			f.Set(Nth(op, 1, ErrIO)) // Set restarts the numbering
			if err := run(f); !errors.Is(err, ErrIO) {
				t.Fatalf("faulted %s returned %v", op, err)
			}
			if f.Count(op) != base+1 || f.Fired() != 1 {
				t.Fatalf("count %d fired %d", f.Count(op), f.Fired())
			}
			if got := content(t, dir, "f1"); got != "data" {
				t.Fatalf("a failed %s changed the file: %q", op, got)
			}
			if _, err := os.Stat(filepath.Join(dir, "d1")); err != nil {
				t.Fatalf("a failed %s removed d1", op)
			}
			for _, n := range []string{"d2", "s1", "l1", "f2"} {
				if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
					t.Fatalf("a failed %s created %s", op, n)
				}
			}
			// The same call passes through when not faulted.
			f.Set(nil)
			if err := run(f); err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			if f.Count(op) != base+2 {
				t.Fatalf("count %d", f.Count(op))
			}
		})
	}
}

func TestOpenFileMissing(t *testing.T) {
	f, _ := newFS(t, nil)
	if _, err := f.OpenFile("/nope"); err == nil {
		t.Fatal("expected an error")
	}
}

var _ = bytes.Equal
