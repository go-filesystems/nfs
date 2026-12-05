//go:build plan9

package nfs

import "errors"

// readOnlyErr: Plan 9 has no errno; its errors are text.
func readOnlyErr() error { return errors.New("read-only file system") }
