//go:build race

package chaos

// raceEnabled: the race detector reserves terabytes of address space, so a
// process under RLIMIT_AS cannot run with it.
const raceEnabled = true
