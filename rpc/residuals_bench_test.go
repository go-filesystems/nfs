package rpc

import (
	"bytes"
	"testing"
)

// BenchmarkReadRecord measures what reassembling one record costs, by the
// shape of its fragments: the buffer is lent back after each, as a server
// does once the call has run.
func BenchmarkReadRecord(b *testing.B) {
	quarter := make([]byte, 256<<10)
	shapes := []struct {
		name string
		rec  []byte
	}{
		{"small-100B", oneFragment(make([]byte, 100)).Bytes()},
		{"one-fragment-1MiB", oneFragment(make([]byte, 1<<20)).Bytes()},
		{"four-fragments-1MiB", fragments(quarter, quarter, quarter, quarter).Bytes()},
		{"fragments-of-1-64KiB", byteFragments(64<<10, true)},
	}
	for _, shape := range shapes {
		b.Run(shape.name, func(b *testing.B) {
			s := &Server{}
			own := make([]byte, 0, smallBuffer)
			r := bytes.NewReader(shape.rec)
			b.SetBytes(int64(len(shape.rec)))
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(shape.rec)
				ch := roomy()
				got, err := s.readRecord(r, own, ch)
				if err != nil {
					b.Fatal(err)
				}
				if cap(got) > smallBuffer {
					giveBack(got)
				}
				ch.release()
			}
		})
	}
}
