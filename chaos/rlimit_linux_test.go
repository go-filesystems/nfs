//go:build linux

package chaos

import "syscall"

// limitAddressSpace is `ulimit -v`: allocations past n bytes of address space
// fail, so a server that allocates what a hostile length asks for dies.
func limitAddressSpace(n uint64) error {
	return syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: n, Max: n})
}
