package nfs

import (
	"fmt"
	"syscall"
	"testing"
)

// ERROR_TOO_MANY_OPEN_FILES is 4 on Windows and is not syscall.EMFILE there.
func TestWindowsTooManyOpenFilesIsJukebox(t *testing.T) {
	err := fmt.Errorf("open: %w", syscall.Errno(4))
	if got := statusFor(err, StatusIO); got != StatusJukebox {
		t.Fatalf("ERROR_TOO_MANY_OPEN_FILES: %v", got)
	}
}
