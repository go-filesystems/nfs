// Package faultfs wraps a host-directory filesystem (osfs) and injects the
// failures a real medium produces: ENOSPC, EIO, a short write that leaves part
// of the data in the file, a failing Sync, a failing Close, and a delay.
//
// A decision function sees every mutating operation and answers with an
// [Action]. Operations are numbered so a test can fail "the 3rd Sync".
package faultfs

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/osfs"
)

// Op names an operation the wrapper can fail.
type Op string

const (
	OpWriteAt   Op = "writeat"
	OpSync      Op = "sync"
	OpClose     Op = "close"
	OpTruncate  Op = "truncate"
	OpWriteFile Op = "writefile"
)

// Errors a test injects.
var (
	ErrNoSpace = &os.PathError{Op: "write", Path: "faultfs", Err: syscall.ENOSPC}
	ErrIO      = &os.PathError{Op: "write", Path: "faultfs", Err: syscall.EIO}
)

// Action is what to do to one operation. The zero value lets it through.
type Action struct {
	// Err, when non-nil, fails the operation.
	Err error
	// Short, for OpWriteAt with Err set: write this many leading bytes first
	// (the file is changed, then the error is returned). Negative = none.
	Short int
	// Delay is slept before the operation.
	Delay time.Duration
}

// Decide chooses the Action for the n-th (1-based, per Op) call of op.
type Decide func(op Op, n int, size int) Action

// FS is the faulting filesystem.
type FS struct {
	*osfs.FS

	mu     sync.Mutex
	decide Decide
	counts map[Op]*atomic.Int64
	fired  atomic.Int64
}

// New wraps inner. decide may be nil (no faults) and replaced later with Set.
func New(inner *osfs.FS, decide Decide) *FS {
	f := &FS{FS: inner, counts: map[Op]*atomic.Int64{}}
	f.Set(decide)
	return f
}

// Set replaces the decision function.
func (f *FS) Set(d Decide) {
	if d == nil {
		d = passThrough
	}
	f.mu.Lock()
	f.decide = d
	f.mu.Unlock()
}

// Fired reports how many operations were failed.
func (f *FS) Fired() int64 { return f.fired.Load() }

func passThrough(Op, int, int) Action { return Action{Short: -1} }

// counter returns op's counter, creating it on first use.
func (f *FS) counter(op Op) *atomic.Int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.counts[op]
	if !ok {
		c = new(atomic.Int64)
		f.counts[op] = c
	}
	return c
}

func (f *FS) act(op Op, size int) Action {
	f.mu.Lock()
	d := f.decide
	f.mu.Unlock()
	n := int(f.counter(op).Add(1))
	a := d(op, n, size)
	if a.Delay > 0 {
		time.Sleep(a.Delay)
	}
	if a.Err != nil {
		f.fired.Add(1)
	}
	return a
}

// WriteFile is the whole-file path.
func (f *FS) WriteFile(p string, data []byte, perm os.FileMode) error {
	if a := f.act(OpWriteFile, len(data)); a.Err != nil {
		if a.Short >= 0 && a.Short < len(data) {
			_ = f.FS.WriteFile(p, data[:a.Short], perm)
		}
		return a.Err
	}
	return f.FS.WriteFile(p, data, perm)
}

// OpenFile wraps the inner handle so its writes can fail.
func (f *FS) OpenFile(p string) (filesystem.File, error) {
	in, err := f.FS.OpenFile(p)
	if err != nil {
		return nil, err
	}
	if w, ok := in.(filesystem.WritableFile); ok {
		return &wfile{WritableFile: w, fs: f}, nil
	}
	return in, nil
}

type wfile struct {
	filesystem.WritableFile
	fs *FS
}

func (w *wfile) WriteAt(p []byte, off int64) (int, error) {
	a := w.fs.act(OpWriteAt, len(p))
	if a.Err == nil {
		return w.WritableFile.WriteAt(p, off)
	}
	if a.Short > 0 {
		n := min(a.Short, len(p))
		m, _ := w.WritableFile.WriteAt(p[:n], off)
		return m, a.Err
	}
	return 0, a.Err
}

func (w *wfile) Sync() error {
	if a := w.fs.act(OpSync, 0); a.Err != nil {
		return a.Err
	}
	return w.WritableFile.Sync()
}

func (w *wfile) Truncate(size int64) error {
	if a := w.fs.act(OpTruncate, int(size)); a.Err != nil {
		return a.Err
	}
	return w.WritableFile.Truncate(size)
}

func (w *wfile) Close() error {
	a := w.fs.act(OpClose, 0)
	err := w.WritableFile.Close() // the descriptor is released either way
	if a.Err != nil {
		return a.Err
	}
	return err
}

// Nth fails exactly the n-th call of op with err.
func Nth(op Op, n int, err error) Decide {
	return func(o Op, i, _ int) Action {
		if o == op && i == n {
			return Action{Err: err, Short: -1}
		}
		return Action{Short: -1}
	}
}

// EveryNth fails every n-th call of op with err.
func EveryNth(op Op, n int, err error) Decide {
	return func(o Op, i, _ int) Action {
		if o == op && i%n == 0 {
			return Action{Err: err, Short: -1}
		}
		return Action{Short: -1}
	}
}

// ShortNth makes the n-th WriteAt write only keep bytes, then fail with err.
func ShortNth(n, keep int, err error) Decide {
	return func(o Op, i, _ int) Action {
		if o == OpWriteAt && i == n {
			return Action{Err: err, Short: keep}
		}
		return Action{Short: -1}
	}
}

// SlowSync delays every Sync.
func SlowSync(d time.Duration) Decide {
	return func(o Op, _, _ int) Action {
		if o == OpSync {
			return Action{Delay: d, Short: -1}
		}
		return Action{Short: -1}
	}
}

var _ = errors.Is
var _ io.WriterAt = (*wfile)(nil)
