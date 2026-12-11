package rpc

import (
	"testing"
	"time"
)

// BenchmarkReplyWrite measures what the window costs a reply of 1 MiB that
// its client takes at once: without one it is a single write, with one a
// write and a deadline for each step.
func BenchmarkReplyWrite(b *testing.B) {
	reply := make([]byte, 1<<20)
	for _, window := range []time.Duration{0, 30 * time.Second} {
		name := "window"
		if window == 0 {
			name = "no-window"
		}
		b.Run(name, func(b *testing.B) {
			c := &countingConn{}
			w := &connWriter{c: c, raw: c, idle: 5 * time.Minute, window: window}
			b.SetBytes(int64(len(reply)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := w.Write(reply); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
