package faultfs

import (
	"os"
	"time"
)

// Path-level operations, counted so a test can see how many times the server
// EXECUTED one (a duplicate request that runs twice shows as 2).
const (
	OpDeleteFile Op = "deletefile"
	OpDeleteDir  Op = "deletedir"
	OpRename     Op = "rename"
	OpMkDir      Op = "mkdir"
	OpSymlink    Op = "symlink"
	OpLink       Op = "link"
	OpTruncPath  Op = "truncatepath"
)

// Count returns how many times op has run (failed or not).
func (f *FS) Count(op Op) int {
	f.mu.Lock()
	c := f.counts[op]
	f.mu.Unlock()
	if c == nil {
		return 0
	}
	return int(c.Load())
}

func (f *FS) DeleteFile(p string) error {
	if a := f.act(OpDeleteFile, 0); a.Err != nil {
		return a.Err
	}
	return f.FS.DeleteFile(p)
}

func (f *FS) DeleteDir(p string) error {
	if a := f.act(OpDeleteDir, 0); a.Err != nil {
		return a.Err
	}
	return f.FS.DeleteDir(p)
}

func (f *FS) Rename(a, b string) error {
	if x := f.act(OpRename, 0); x.Err != nil {
		return x.Err
	}
	return f.FS.Rename(a, b)
}

func (f *FS) MkDir(p string, perm os.FileMode) error {
	if a := f.act(OpMkDir, 0); a.Err != nil {
		return a.Err
	}
	return f.FS.MkDir(p, perm)
}

func (f *FS) Symlink(target, link string) error {
	if a := f.act(OpSymlink, 0); a.Err != nil {
		return a.Err
	}
	return f.FS.Symlink(target, link)
}

func (f *FS) Link(a, b string) error {
	if x := f.act(OpLink, 0); x.Err != nil {
		return x.Err
	}
	return f.FS.Link(a, b)
}

func (f *FS) Truncate(p string, size int64) error {
	if a := f.act(OpTruncPath, int(size)); a.Err != nil {
		return a.Err
	}
	return f.FS.Truncate(p, size)
}

// DelayOps delays every call of the listed ops by d.
func DelayOps(d time.Duration, ops ...Op) Decide {
	set := map[Op]bool{}
	for _, o := range ops {
		set[o] = true
	}
	return func(o Op, _, _ int) Action {
		if set[o] {
			return Action{Delay: d, Short: -1}
		}
		return Action{Short: -1}
	}
}
