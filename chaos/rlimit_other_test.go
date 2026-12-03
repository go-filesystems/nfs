//go:build !linux

package chaos

import "errors"

// limitAddressSpace: RLIMIT_AS is enforced on linux only (macOS accepts the
// call and ignores it), so there is nothing to apply.
func limitAddressSpace(uint64) error {
	return errors.New("RLIMIT_AS is not enforced on this OS")
}
