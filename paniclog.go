package nfs

import (
	"fmt"
	"log"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// panicLogEvery is the least time between two logged recovered panics of one
// site; the ones in between are counted and reported with the next line. A
// driver whose every error is hollow would otherwise write a stack per request.
const panicLogEvery = time.Second

// panicLogger is where logRecovered writes: the logger given to
// [Server.SetErrorLog] (the last one set, since statusFor and sameFS serve
// every Server of the process), or the log package's standard logger.
var panicLogger atomic.Pointer[log.Logger]

// panicSite is the rate limit of one place that recovers. Each site has its
// own, so a flood from one cannot hide the reports of another.
type panicSite struct {
	name       string
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

var (
	siteStatusFor = &panicSite{name: "statusFor"}
	siteSameFS    = &panicSite{name: "sameFS"}
)

// panicLogNow is the clock of the limiter (replaceable by a test).
var panicLogNow = time.Now

// logRecovered reports a panic that statusFor or sameFS recovered from, with
// its value and stack, at most once per [panicLogEvery] per site. Call it from
// inside the deferred function that called recover, so the stack is the
// panic's. The value is quoted, so a driver's message cannot forge a log line;
// the stack goes on its own lines after it. It never panics: a logging fault
// must not undo the recover it reports.
func logRecovered(site *panicSite, v any) {
	defer func() { _ = recover() }()
	n, ok := site.admit()
	if !ok {
		return
	}
	l := panicLogger.Load()
	if l == nil {
		l = log.Default()
	}
	l.Printf("nfs: %s recovered from a panic in a driver error (%d more suppressed since the last report): value %s\n%s",
		site.name, n, strconv.Quote(describePanic(v)), debug.Stack())
}

// admit decides whether the site may report now, and how many reports it
// swallowed since the last one.
func (p *panicSite) admit() (suppressed int, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := panicLogNow()
	if !p.last.IsZero() && t.Sub(p.last) < panicLogEvery {
		p.suppressed++
		return 0, false
	}
	p.last = t
	suppressed, p.suppressed = p.suppressed, 0
	return suppressed, true
}

// describePanic renders a panic value; a value whose own String or Error
// method panics is named by its type instead.
func describePanic(v any) (s string) {
	defer func() {
		if recover() != nil {
			s = "(unprintable value)"
		}
	}()
	if e, ok := v.(error); ok {
		return e.Error()
	}
	if st, ok := v.(interface{ String() string }); ok {
		return st.String()
	}
	return fmt.Sprint(v)
}
