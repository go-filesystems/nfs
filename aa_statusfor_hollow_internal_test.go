package nfs

import (
	"io/fs"
	"os"
	"testing"
)

// A driver error whose own methods panic answers the fallback status, whatever
// its shape: the guards in errorLeaves name two types, the recover in
// statusFor covers the rest. Cases are named by a label and the test never
// formats err itself (see TestErrorTextSurvivesAnEmptyPathError).
//
// ⛔ Every case here is a real nil dereference that the recover must catch.
// Under qemu-user (the emulated CI lanes, which set QEMU_CPU) such a fault
// was reported at a far address on main at a1220bc, so the Go runtime called
// it "unexpected fault address" and killed the test binary past any recover.
// That is the emulator, not the code under test: the native lanes run it.
func TestStatusForSurvivesEveryHollowError(t *testing.T) {
	if os.Getenv("QEMU_CPU") != "" {
		t.Skip("qemu-user can make a nil dereference a fatal fault, past any recover")
	}
	var typedNilPath *fs.PathError
	var typedNilSyscall *os.SyscallError
	for _, c := range []struct {
		label string
		err   error
	}{
		{"syscall error with no Err", &os.SyscallError{Syscall: "open"}},
		{"wrapped syscall error with no Err", hollowWrap{&os.SyscallError{Syscall: "open"}}},
		{"path error holding a syscall error with no Err", &fs.PathError{Op: "open", Path: "x", Err: &os.SyscallError{Syscall: "open"}}},
		{"typed-nil path error", typedNilPath},
		{"path error holding a typed-nil syscall error", &fs.PathError{Op: "open", Path: "x", Err: typedNilSyscall}},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: statusFor panicked: %v", c.label, r)
				}
			}()
			if got := statusFor(c.err, StatusIO); got != StatusIO {
				t.Errorf("%s: %v, want the fallback", c.label, got)
			}
		}()
	}
}

// hollowWrap wraps an error without reading its text.
type hollowWrap struct{ inner error }

func (w hollowWrap) Error() string { return "wrapped" }
func (w hollowWrap) Unwrap() error { return w.inner }
