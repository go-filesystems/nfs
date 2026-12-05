package nfs

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// Round 9, item 6: a driver that composes its message from a name a client
// chose must not have that name read as a status: only the cause at the end of
// the chain is read.
func TestStatusIgnoresAClientNameInsideAWrapper(t *testing.T) {
	cause := errors.New("checksum mismatch")
	for _, name := range []string{"/not found", "/no such", "/read-only", "/already exists", "/too many links", "/not empty"} {
		err := fmt.Errorf("img: read inode of %q: %w", name, cause)
		if got := statusFor(err, StatusIO); got != StatusIO {
			t.Errorf("name %q turned a checksum failure into %d, want IO", name, got)
		}
		nested := fmt.Errorf("outer %q: %w", name, err)
		if got := statusFor(nested, StatusIO); got != StatusIO {
			t.Errorf("nested name %q gave %d, want IO", name, got)
		}
	}
	// What a driver says about itself, with nothing wrapped, is still read.
	if got := statusFor(errors.New("inode not found"), StatusIO); got != StatusNoEnt {
		t.Errorf("a bare driver text gave %d, want NOENT", got)
	}
	// And a sentinel in the chain wins over the words around it.
	if got := statusFor(fmt.Errorf("read-only %q: %w", "/x", fs.ErrNotExist), StatusIO); got != StatusNoEnt {
		t.Errorf("a wrapped sentinel gave %d, want NOENT", got)
	}
}
