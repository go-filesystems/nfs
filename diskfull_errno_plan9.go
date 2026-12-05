package nfs

import "errors"

// Plan 9's syscall has no errno numbers: its errors are strings. These two
// are never returned by anything, so nothing matches them, and a driver's
// "no space" still reaches NFS3ERR_NOSPC through the text fallback.
var (
	errQuota   = errors.New("nfs: no errno EDQUOT on plan9")
	errNoSpace = errors.New("nfs: no errno ENOSPC on plan9")

	errProcFiles = errors.New("nfs: no errno EMFILE on plan9")
	errSysFiles  = errors.New("nfs: no errno ENFILE on plan9")
)

// errProcFilesAlt is the Windows second spelling of errProcFiles; plan9 has
// none, so it is a stand-in nothing returns.
var errProcFilesAlt = errors.New("nfs: no second EMFILE spelling on plan9")
