package nfs

import (
	"bytes"
	"io/fs"
	"log"
	"strings"
	"testing"
	"time"
)

func capturePanicLog(t *testing.T, now *time.Time) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	for _, s := range []*panicSite{siteStatusFor, siteSameFS} {
		s.mu.Lock()
		s.last, s.suppressed = time.Time{}, 0
		s.mu.Unlock()
	}
	panicLogger.Store(log.New(&buf, "", 0))
	panicLogNow = func() time.Time { return *now }
	t.Cleanup(func() { panicLogger.Store(nil); panicLogNow = time.Now })
	return &buf
}

// A recovered panic in statusFor still answers the fallback, and is logged
// with its value and stack, through the SetErrorLog logger, at most once per
// panicLogEvery.
func TestStatusForLogsTheRecoveredPanicRateLimited(t *testing.T) {
	now := time.Unix(1000, 0)
	buf := capturePanicLog(t, &now)
	var hollow *fs.PathError
	for i := 0; i < 5; i++ {
		if got := statusFor(hollow, StatusIO); got != StatusIO {
			t.Fatalf("statusFor(hollow) = %v, want the fallback", got)
		}
	}
	out := buf.String()
	if strings.Count(out, "recovered from a panic") != 1 || !strings.Contains(out, "statusFor") || !strings.Contains(out, "goroutine") {
		t.Fatalf("want one report with the value and a stack, got %q", out)
	}
	buf.Reset()
	now = now.Add(2 * panicLogEvery)
	statusFor(hollow, StatusIO)
	if !strings.Contains(buf.String(), "(4 more suppressed") {
		t.Fatalf("second report should count the 4 suppressed: %q", buf.String())
	}
}

// One site flooding must not hide the other, and a newline in the value must
// not forge a line.
func TestPanicLogSitesAreIndependentAndTheValueIsQuoted(t *testing.T) {
	now := time.Unix(1000, 0)
	buf := capturePanicLog(t, &now)
	for i := 0; i < 10; i++ {
		logRecovered(siteStatusFor, "flood")
	}
	logRecovered(siteSameFS, "evil\nnfs: forged line")
	out := buf.String()
	if !strings.Contains(out, "sameFS recovered") {
		t.Fatalf("a statusFor flood hid the sameFS report: %q", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "nfs: forged line") {
			t.Fatalf("the panic value forged a log line: %q", out)
		}
	}
	if !strings.Contains(out, `"evil\nnfs: forged line"`) {
		t.Fatalf("the value is not quoted: %q", out)
	}
}
