package nfs

import (
	"log"
	"runtime/debug"
	"sync"
	"time"
)

// panicLogEvery is the least time between two logged recovered panics; the
// ones in between are counted and reported with the next line. A driver whose
// every error is hollow would otherwise write a stack per request.
const panicLogEvery = time.Second

var panicLog struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
	out        func(format string, args ...any) // nil: the log package's standard logger
	now        func() time.Time                 // nil: time.Now
}

// logRecovered reports a panic that statusFor or sameFS recovered from, with
// its value and stack, at most once per [panicLogEvery]. Call it from inside
// the deferred function that called recover, so the stack is the panic's.
// It never panics: a logging fault must not undo the recover it reports.
func logRecovered(where string, v any) {
	defer func() { _ = recover() }()
	panicLog.mu.Lock()
	now := time.Now
	if panicLog.now != nil {
		now = panicLog.now
	}
	t := now()
	if !panicLog.last.IsZero() && t.Sub(panicLog.last) < panicLogEvery {
		panicLog.suppressed++
		panicLog.mu.Unlock()
		return
	}
	panicLog.last = t
	n := panicLog.suppressed
	panicLog.suppressed = 0
	out := panicLog.out
	panicLog.mu.Unlock()
	if out == nil {
		out = log.Printf
	}
	out("nfs: %s recovered from a panic in a driver error (%d more suppressed since the last report): %v\n%s",
		where, n, v, debug.Stack())
}
