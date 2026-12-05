//go:build !plan9

package nfs

import "syscall"

// readOnlyErr is an error that carries the platform's read-only errno.
func readOnlyErr() error { return syscall.EROFS }
