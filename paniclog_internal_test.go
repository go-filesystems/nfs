package nfs

import (
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"
)

// A recovered panic in statusFor still answers the fallback, and is logged
// with its value and stack, at most once per panicLogEvery.
func TestStatusForLogsTheRecoveredPanicRateLimited(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	now := time.Unix(1000, 0)
	panicLog.mu.Lock()
	panicLog.last, panicLog.suppressed = time.Time{}, 0
	panicLog.out = func(f string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, a...)); mu.Unlock() }
	panicLog.now = func() time.Time { return now }
	panicLog.mu.Unlock()
	t.Cleanup(func() {
		panicLog.mu.Lock()
		panicLog.out, panicLog.now = nil, nil
		panicLog.mu.Unlock()
	})

	var hollow *fs.PathError
	for i := 0; i < 5; i++ {
		if got := statusFor(hollow, StatusIO); got != StatusIO {
			t.Fatalf("statusFor(hollow) = %v, want the fallback", got)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "statusFor") || !strings.Contains(lines[0], "goroutine") {
		t.Fatalf("want one line with the value and a stack, got %q", lines)
	}
	now = now.Add(2 * panicLogEvery)
	statusFor(hollow, StatusIO)
	if len(lines) != 2 || !strings.Contains(lines[1], "(4 more suppressed") {
		t.Fatalf("second report should count the 4 suppressed: %q", lines)
	}
}
