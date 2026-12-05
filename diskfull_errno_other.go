//go:build !plan9 && !windows

package nfs

import "syscall"

// Off Windows the per-process errno is EMFILE alone; the second name is the
// same error, so statusFor's second test is a repeat there.
var errProcFilesAlt error = syscall.EMFILE
