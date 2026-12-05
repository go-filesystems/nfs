package nfs

import (
	"errors"
	"testing"
)

type selfWrapping struct{}

func (selfWrapping) Error() string   { return "driver says: not found" }
func (e selfWrapping) Unwrap() error { return e }

// An error whose Unwrap returns itself must end the walk, and a chain deeper
// than the bound is read at its bound rather than looped on.
func TestErrorTextEndsOnACyclicChain(t *testing.T) {
	if got := errorText(selfWrapping{}); got != "" {
		t.Fatalf("cyclic chain text %q, want none", got)
	}
	if got := errorText(errors.New("bare cause")); got != "bare cause" {
		t.Fatalf("a bare error read as %q", got)
	}
	err := errors.New("cause")
	for range errorDepth + 10 {
		err = wrapped{err}
	}
	if got := errorText(err); got != "" {
		t.Fatalf("a chain deeper than the bound read as %q", got)
	}
}

type wrapped struct{ in error }

func (wrapped) Error() string   { return "wrapped" }
func (w wrapped) Unwrap() error { return w.in }
