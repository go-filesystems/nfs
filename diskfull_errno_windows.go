package nfs

import "syscall"

// Windows reports a full descriptor table as ERROR_TOO_MANY_OPEN_FILES (4), a
// different Errno from the invented syscall.EMFILE that diskfull_errno.go
// names there, so errors.Is does not equate them.
var errProcFilesAlt error = syscall.Errno(4)
