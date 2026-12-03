package blockoracle

import (
	"bytes"
	"testing"
)

const bs = 512

func kinds(v []Violation) []Kind {
	var k []Kind
	for _, x := range v {
		k = append(k, x.Kind)
	}
	return k
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	b := make([]byte, bs)
	s := Stamp{FileID: 7, Gen: 9, Writer: 3}
	Encode(b, s, 4096)
	h, c := Decode(b)
	if c != ClassOK || h.Stamp != s || h.Offset != 4096 || h.Length != bs {
		t.Fatalf("got %+v %v", h, c)
	}
	if _, c := Decode(make([]byte, bs)); c != ClassZero {
		t.Fatalf("zero block classified %v", c)
	}
	if _, c := Decode(bytes.Repeat([]byte{1}, bs)); c != ClassGarbage {
		t.Fatalf("garbage classified %v", c)
	}
}

func TestTornIsDetectedAndLocated(t *testing.T) {
	a, b := make([]byte, bs), make([]byte, bs)
	Encode(a, Stamp{FileID: 1, Gen: 1}, 0)
	Encode(b, Stamp{FileID: 1, Gen: 2}, 0)
	mix := append(append([]byte(nil), a[:300]...), b[300:]...)
	if _, c := Decode(mix); c != ClassTorn {
		t.Fatalf("mixed block classified %v", c)
	}
	from, to, ok := TornSpan(mix)
	if !ok || from < 300-8 || to != bs-1 {
		t.Fatalf("span = %d..%d ok=%v", from, to, ok)
	}
	// Only a torn block has a span; every other class answers 0, 0, false.
	for name, blk := range map[string][]byte{
		"ok": a, "zero": make([]byte, bs), "garbage": bytes.Repeat([]byte{1}, bs), "short": a[:10],
	} {
		if f, e, ok := TornSpan(blk); f != 0 || e != 0 || ok {
			t.Fatalf("%s block: span %d..%d ok=%v", name, f, e, ok)
		}
	}
	flip := append([]byte(nil), a...)
	flip[100] ^= 1
	if _, c := Decode(flip); c != ClassTorn {
		t.Fatalf("bit flip classified %v", c)
	}
}

func TestTrackerVerdicts(t *testing.T) {
	tr := NewTracker(1, bs)

	// Initial state: zeroes are fine until something is acknowledged.
	if v := tr.CheckRead(tr.Tick(), 0, make([]byte, bs)); len(v) != 0 {
		t.Fatalf("fresh zero block flagged: %v", v)
	}

	w1 := tr.Begin(1, 0, 1)
	w1.Ack()
	w2 := tr.Begin(2, 0, 1)
	w2.Ack()

	// Lost: zeroes after an acknowledged write.
	if k := kinds(tr.CheckRead(tr.Tick(), 0, make([]byte, bs))); len(k) != 1 || k[0] != KindLost {
		t.Fatalf("lost: %v", k)
	}
	// Stale: w1's bytes after w2 was acknowledged.
	if k := kinds(tr.CheckRead(tr.Tick(), 0, w1.Data())); len(k) != 1 || k[0] != KindStale {
		t.Fatalf("stale: %v", k)
	}
	// Current: w2's bytes.
	if v := tr.CheckRead(tr.Tick(), 0, w2.Data()); len(v) != 0 {
		t.Fatalf("current flagged: %v", v)
	}
	// Misplaced: w2's block 0 read at block 1.
	if k := kinds(tr.CheckRead(tr.Tick(), 1, w2.Data())); len(k) != 1 || k[0] != KindMisplaced {
		t.Fatalf("misplaced: %v", k)
	}
	// Unexpected: a block nobody wrote there (a stamp of another file).
	other := make([]byte, bs)
	Encode(other, Stamp{FileID: 1, Gen: 99}, 0)
	if k := kinds(tr.CheckRead(tr.Tick(), 0, other)); len(k) != 1 || k[0] != KindUnexpected {
		t.Fatalf("unexpected: %v", k)
	}
	// Torn.
	mix := append(append([]byte(nil), w1.Data()[:200]...), w2.Data()[200:]...)
	if k := kinds(tr.CheckRead(tr.Tick(), 0, mix)); len(k) != 1 || k[0] != KindTorn {
		t.Fatalf("torn: %v", k)
	}
	// Garbage.
	if k := kinds(tr.CheckRead(tr.Tick(), 0, bytes.Repeat([]byte{9}, bs))); len(k) != 1 || k[0] != KindGarbage {
		t.Fatalf("garbage: %v", k)
	}
	// Missing tail.
	if k := kinds(tr.CheckMissing(tr.Tick(), 0, 2)); len(k) != 1 || k[0] != KindLost {
		t.Fatalf("missing: %v", k)
	}
	if tr.Blocks() != 1 || tr.BlockSize() != bs {
		t.Fatalf("Blocks/BlockSize = %d/%d", tr.Blocks(), tr.BlockSize())
	}
}

func TestUnacknowledgedWritesMayLandOrNot(t *testing.T) {
	tr := NewTracker(1, bs)
	w1 := tr.Begin(1, 0, 1)
	w1.Ack()
	failed := tr.Begin(2, 0, 1)
	failed.Fail()
	weak := tr.Begin(3, 0, 1)
	weak.AckUnstable()
	pending := tr.Begin(4, 0, 1)
	for name, w := range map[string]*Write{"acked": w1, "failed": failed, "weak": weak, "pending": pending} {
		if v := tr.CheckRead(tr.Tick(), 0, w.Data()); len(v) != 0 {
			t.Errorf("%s flagged: %v", name, v)
		}
	}
	// The weak write becomes durable: the earlier acked one is now stale.
	weak.Committed()
	if k := kinds(tr.CheckRead(tr.Tick(), 0, w1.Data())); len(k) != 1 || k[0] != KindStale {
		t.Fatalf("after commit: %v", k)
	}
}

// A write the server answered with an error is ordered by its reply: its bytes
// are legal until a later write is acknowledged, and stale after (the M9b
// mutation re-applied such a write over the next acknowledged one).
func TestRejectedWriteIsSupersededLikeAnAcknowledgedOne(t *testing.T) {
	tr := NewTracker(1, bs)
	rejected := tr.Begin(1, 0, 1)
	rejected.Reject()
	if v := tr.CheckRead(tr.Tick(), 0, rejected.Data()); len(v) != 0 {
		t.Fatalf("a rejected write may have landed before its reply: %v", v)
	}
	next := tr.Begin(2, 0, 1)
	next.Ack()
	if k := kinds(tr.CheckRead(tr.Tick(), 0, rejected.Data())); len(k) != 1 || k[0] != KindStale {
		t.Fatalf("rejected write over a later acknowledged one: %v", k)
	}
	// A write started before the reply is concurrent with it.
	tr2 := NewTracker(1, bs)
	early := tr2.Begin(1, 0, 1)
	late := tr2.Begin(2, 0, 1)
	early.Reject()
	late.Ack()
	if v := tr2.CheckRead(tr2.Tick(), 0, early.Data()); len(v) != 0 {
		t.Fatalf("concurrent rejected write flagged: %v", v)
	}
}

// An unanswered write (timeout, reset) may land at any time, and a resent one
// is a new, later write.
func TestResendMakesTheWriteNewAgain(t *testing.T) {
	tr := NewTracker(1, bs)
	w := tr.Begin(1, 0, 1)
	w.AckUnstable()
	other := tr.Begin(2, 0, 1)
	other.Ack()
	if k := kinds(tr.CheckRead(tr.Tick(), 0, w.Data())); len(k) != 1 || k[0] != KindStale {
		t.Fatalf("unstable write under a later acknowledged one: %v", k)
	}
	w.Resend()
	w.Ack()
	if k := kinds(tr.CheckRead(tr.Tick(), 0, other.Data())); len(k) != 1 || k[0] != KindStale {
		t.Fatalf("after the resend the other write is the old one: %v", k)
	}
	gaveUp := tr.Begin(3, 0, 1)
	gaveUp.Fail()
	later := tr.Begin(4, 0, 1)
	later.Ack()
	if v := tr.CheckRead(tr.Tick(), 0, gaveUp.Data()); len(v) != 0 {
		t.Fatalf("an unanswered write may land late: %v", v)
	}
}

func TestCheckSize(t *testing.T) {
	tr := NewTracker(1, bs)
	w := tr.Begin(1, 3, 1)
	w.Ack()
	pending := tr.Begin(2, 5, 1)
	_ = pending
	now := tr.Tick()
	if v := tr.CheckSize(now, 4*bs); len(v) != 0 {
		t.Fatalf("exact acknowledged end flagged: %v", v)
	}
	if v := tr.CheckSize(now, 6*bs); len(v) != 0 {
		t.Fatalf("end of the unacknowledged write flagged: %v", v)
	}
	if k := kinds(tr.CheckSize(now, 3*bs)); len(k) != 1 || k[0] != KindLost {
		t.Fatalf("short file: %v", k)
	}
	if k := kinds(tr.CheckSize(now, 6*bs+1)); len(k) != 1 || k[0] != KindUnexpected {
		t.Fatalf("long file: %v", k)
	}
}

func TestConcurrentOverlapAllowsEither(t *testing.T) {
	tr := NewTracker(1, bs)
	a := tr.Begin(1, 0, 1)
	b := tr.Begin(2, 0, 1) // started before a was acknowledged: concurrent
	a.Ack()
	b.Ack()
	for _, w := range []*Write{a, b} {
		if v := tr.CheckRead(tr.Tick(), 0, w.Data()); len(v) != 0 {
			t.Fatalf("concurrent writer flagged: %v", v)
		}
	}
}

func TestReadStartedBeforeAckAllowsOldContent(t *testing.T) {
	tr := NewTracker(1, bs)
	w1 := tr.Begin(1, 0, 1)
	w1.Ack()
	start := tr.Tick()
	w2 := tr.Begin(2, 0, 1)
	w2.Ack()
	if v := tr.CheckRead(start, 0, w1.Data()); len(v) != 0 {
		t.Fatalf("a read that started before w2 was acked may see w1: %v", v)
	}
}

func TestMultiBlockWrite(t *testing.T) {
	tr := NewTracker(5, bs)
	w := tr.Begin(1, 2, 3)
	if w.Offset() != 2*bs || len(w.Data()) != 3*bs || w.Stamp().FileID != 5 {
		t.Fatalf("offset %d len %d", w.Offset(), len(w.Data()))
	}
	w.Ack()
	if v := tr.CheckRead(tr.Tick(), 2, w.Data()); len(v) != 0 {
		t.Fatalf("%v", v)
	}
	if tr.Blocks() != 5 {
		t.Fatalf("Blocks = %d", tr.Blocks())
	}
	if (Violation{Kind: KindLost, Block: 3, Detail: "x"}).String() == "" || ClassOK.String() != "ok" {
		t.Fatal("String")
	}
}
