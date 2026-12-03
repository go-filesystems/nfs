// Package blockoracle is the data-integrity oracle of the NFS chaos harness.
//
// It is the same idea as fio's verify header: every block a test writes
// carries WHERE it belongs (file id and byte offset), WHICH write produced it
// (generation and writer) and a CRC-32C over the whole block, so a reader can
// tell, for each block it reads back, whether it is
//
//   - whole and expected,
//   - torn (a mix of two writes, or a bit-flip: the CRC fails),
//   - misplaced (a valid block that belongs at another offset or file),
//   - stale (a valid block that an ACKNOWLEDGED later write superseded),
//   - lost (zeroes where an acknowledged write must be), or
//   - unexpected (a valid block nobody ever tried to write there).
//
// The [Tracker] supplies the expectation. It does not assume writes are
// serialised: a stamp is superseded only by a write that STARTED after the
// stamp was acknowledged (a happens-before edge the client can observe), and an
// unacknowledged write (timeout, reset, error) is allowed to have landed or not
// — RFC 1813 §3.3.7 says a failed WRITE leaves the data indeterminate.
package blockoracle

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"sync"
)

// HeaderSize is the size of the header at the start of every block.
const HeaderSize = 36

// MinBlock is the smallest block the format supports.
const MinBlock = 64

const magic uint32 = 0x4e465342 // "NFSB"

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Stamp identifies one write of one block.
type Stamp struct {
	FileID uint32
	Gen    uint64
	Writer uint32
}

// Header is what Decode finds at the start of a block.
type Header struct {
	Stamp
	Offset uint64
	Length uint32
}

// Class is what Decode can say about a block on its own, without expectations.
type Class int

const (
	// ClassOK is a block whose magic, length and CRC are consistent.
	ClassOK Class = iota
	// ClassZero is an all-zero block (a hole, or a write that was lost).
	ClassZero
	// ClassTorn is a block with a valid header whose payload or CRC disagree
	// with it: two writes interleaved inside it, or damage.
	ClassTorn
	// ClassGarbage is a block that is neither zero nor carries our header.
	ClassGarbage
)

func (c Class) String() string {
	return [...]string{"ok", "zero", "torn", "garbage"}[c]
}

// payload fills p with a stream determined by the header fields, so that a
// block can be regenerated from its header and compared byte for byte.
func payload(p []byte, s Stamp, off uint64) {
	x := uint64(s.FileID)<<32 ^ s.Gen*0x9e3779b97f4a7c15 ^ uint64(s.Writer)<<17 ^ off*0xbf58476d1ce4e5b9
	for i := 0; i < len(p); i += 8 {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		z ^= z >> 31
		var w [8]byte
		binary.LittleEndian.PutUint64(w[:], z)
		copy(p[i:], w[:])
	}
}

// Encode writes one block for stamp s that belongs at byte offset off of its
// file. len(dst) is the block size and must be at least [MinBlock].
func Encode(dst []byte, s Stamp, off uint64) {
	if len(dst) < MinBlock {
		panic("blockoracle: block smaller than MinBlock")
	}
	binary.BigEndian.PutUint32(dst[0:], magic)
	binary.BigEndian.PutUint32(dst[4:], s.FileID)
	binary.BigEndian.PutUint64(dst[8:], off)
	binary.BigEndian.PutUint64(dst[16:], s.Gen)
	binary.BigEndian.PutUint32(dst[24:], s.Writer)
	binary.BigEndian.PutUint32(dst[28:], uint32(len(dst)))
	payload(dst[HeaderSize:], s, off)
	c := crc32.Update(0, castagnoli, dst[:32])
	c = crc32.Update(c, castagnoli, dst[HeaderSize:])
	binary.BigEndian.PutUint32(dst[32:], c)
}

// Decode classifies a block. For ClassOK and ClassTorn the header is filled in
// from what the block says about itself.
func Decode(b []byte) (Header, Class) {
	zero := true
	for _, v := range b {
		if v != 0 {
			zero = false
			break
		}
	}
	if zero {
		return Header{}, ClassZero
	}
	if len(b) < MinBlock || binary.BigEndian.Uint32(b[0:]) != magic {
		return Header{}, ClassGarbage
	}
	h := Header{
		Stamp: Stamp{
			FileID: binary.BigEndian.Uint32(b[4:]),
			Gen:    binary.BigEndian.Uint64(b[16:]),
			Writer: binary.BigEndian.Uint32(b[24:]),
		},
		Offset: binary.BigEndian.Uint64(b[8:]),
		Length: binary.BigEndian.Uint32(b[28:]),
	}
	c := crc32.Update(0, castagnoli, b[:32])
	c = crc32.Update(c, castagnoli, b[HeaderSize:])
	if int(h.Length) != len(b) || c != binary.BigEndian.Uint32(b[32:]) {
		return h, ClassTorn
	}
	return h, ClassOK
}

// TornSpan reports, for a ClassTorn block, the first and last payload byte that
// differ from what its own header predicts — a short span is a bit-flip, a
// span reaching the block's end is a write that stopped short, and one that
// starts mid-block is two writes meeting there.
func TornSpan(b []byte) (from, to int, ok bool) {
	h, c := Decode(b)
	if c != ClassTorn { // Decode only says Torn for len(b) >= MinBlock
		return 0, 0, false
	}
	want := make([]byte, len(b)-HeaderSize)
	payload(want, h.Stamp, h.Offset)
	from, to = -1, -1
	for i, v := range b[HeaderSize:] {
		if v != want[i] {
			if from < 0 {
				from = i + HeaderSize
			}
			to = i + HeaderSize
		}
	}
	return from, to, from >= 0
}

// Kind is the verdict on a block, given expectations.
type Kind int

const (
	KindTorn Kind = iota
	KindStale
	KindMisplaced
	KindLost
	KindUnexpected
	KindGarbage
)

func (k Kind) String() string {
	return [...]string{"torn", "stale", "misplaced", "lost", "unexpected", "garbage"}[k]
}

// Violation is one block that is not one of the allowed states.
type Violation struct {
	Kind   Kind
	Block  int
	Detail string
}

func (v Violation) String() string {
	return fmt.Sprintf("block %d: %s: %s", v.Block, v.Kind, v.Detail)
}

type state int

const (
	statePending  state = iota // issued, no verdict: may or may not have landed
	stateFailed                // the client gave up (timeout, reset): may land at ANY later time
	stateWeak                  // acknowledged UNSTABLE: not yet durable (see Write.Committed)
	stateAcked                 // acknowledged and durable: must survive
	stateRejected              // the server REPLIED with an error: must not land after the reply
)

type attempt struct {
	stamp      Stamp
	start, end uint64 // logical clock; end is meaningful for stateAcked only
	st         state
}

// Tracker records every write a test makes and judges what is read back.
// It is safe for concurrent use.
type Tracker struct {
	fileID    uint32
	blockSize int

	mu     sync.Mutex
	clock  uint64
	gen    uint64
	blocks map[int][]*attempt
}

// NewTracker returns a tracker for one file.
func NewTracker(fileID uint32, blockSize int) *Tracker {
	if blockSize < MinBlock {
		panic("blockoracle: block smaller than MinBlock")
	}
	return &Tracker{fileID: fileID, blockSize: blockSize, blocks: map[int][]*attempt{}}
}

// BlockSize returns the block size.
func (t *Tracker) BlockSize() int { return t.blockSize }

// Write is one write of one or more consecutive blocks.
type Write struct {
	t        *Tracker
	first    int
	n        int
	stamp    Stamp
	attempts []*attempt
	data     []byte
}

// Begin registers a write of n blocks starting at block first and returns it.
// Data() holds the bytes to send, at byte offset Offset().
func (t *Tracker) Begin(writer uint32, first, n int) *Write {
	t.mu.Lock()
	t.gen++
	t.clock++
	w := &Write{t: t, first: first, n: n, stamp: Stamp{FileID: t.fileID, Gen: t.gen, Writer: writer}}
	for i := range n {
		a := &attempt{stamp: w.stamp, start: t.clock}
		t.blocks[first+i] = append(t.blocks[first+i], a)
		w.attempts = append(w.attempts, a)
	}
	t.mu.Unlock()
	w.data = make([]byte, n*t.blockSize)
	for i := range n {
		Encode(w.data[i*t.blockSize:(i+1)*t.blockSize], w.stamp, uint64(first+i)*uint64(t.blockSize))
	}
	return w
}

// Data returns the bytes of the write.
func (w *Write) Data() []byte { return w.data }

// Offset returns the byte offset the data belongs at.
func (w *Write) Offset() uint64 { return uint64(w.first) * uint64(w.t.blockSize) }

// Stamp returns the write's stamp.
func (w *Write) Stamp() Stamp { return w.stamp }

func (w *Write) set(st state) {
	w.t.mu.Lock()
	w.t.clock++
	for _, a := range w.attempts {
		a.st = st
		a.end = w.t.clock
	}
	w.t.mu.Unlock()
}

// Ack records that the server acknowledged the write as stable (FILE_SYNC, or
// UNSTABLE followed by a COMMIT with the same verifier): it must survive.
func (w *Write) Ack() { w.set(stateAcked) }

// AckUnstable records an UNSTABLE acknowledgement: until [Write.Committed] the
// write is treated like an unacknowledged one (it may be lost on a crash).
func (w *Write) AckUnstable() { w.set(stateWeak) }

// Committed upgrades an UNSTABLE acknowledgement once a COMMIT whose verifier
// equals the WRITE's has succeeded.
func (w *Write) Committed() { w.set(stateAcked) }

// Fail records that the client gave up on the write with NO reply (a timeout or
// a reset): it may have landed fully, partly or not at all, and may land late,
// so its content stays legal for as long as nothing proves otherwise.
func (w *Write) Fail() { w.set(stateFailed) }

// Reject records that the server REPLIED with an error (or a short count). The
// reply is an end time: the write may have landed partly BEFORE it, but a
// server that applies it again afterwards, over a later acknowledged write,
// has corrupted the file, and the oracle reports that as stale.
func (w *Write) Reject() { w.set(stateRejected) }

// Resend returns the write to the unanswered state, with a new start, for a
// client that sends the same bytes again (after a COMMIT verifier change).
func (w *Write) Resend() {
	w.t.mu.Lock()
	w.t.clock++
	for _, a := range w.attempts {
		a.st = statePending
		a.start = w.t.clock
		a.end = 0
	}
	w.t.mu.Unlock()
}

// Tick returns the logical time now; pass it to [Tracker.CheckRead] as the
// instant the read STARTED.
func (t *Tracker) Tick() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clock++
	return t.clock
}

// superseded reports whether a is no longer an allowed content for its block
// as seen by a reader that started at readStart: some acknowledged write began
// after a was acknowledged and was itself acknowledged before the read.
func superseded(list []*attempt, a *attempt, readStart uint64) bool {
	if a.st == statePending || a.st == stateFailed {
		// A write with no reply may land late; every answered one (acknowledged,
		// unstable or rejected) has an end and is ordered against the rest.
		return false
	}
	for _, b := range list {
		if b != a && b.st == stateAcked && b.start > a.end && b.end < readStart {
			return true
		}
	}
	return false
}

// initialSuperseded reports whether the all-zero initial state is gone: any
// write acknowledged before the read started removed it.
func initialSuperseded(list []*attempt, readStart uint64) bool {
	for _, b := range list {
		if b.st == stateAcked && b.end < readStart {
			return true
		}
	}
	return false
}

// CheckRead judges data, read from byte offset firstBlock*BlockSize, which must
// be a whole number of blocks long (the caller trims a short read at EOF and
// passes missing tail blocks through [Tracker.CheckMissing]). readStart is the
// [Tracker.Tick] taken BEFORE the READ was sent.
func (t *Tracker) CheckRead(readStart uint64, firstBlock int, data []byte) []Violation {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Violation
	bs := t.blockSize
	for i := 0; i+bs <= len(data); i += bs {
		blk := firstBlock + i/bs
		b := data[i : i+bs]
		h, c := Decode(b)
		list := t.blocks[blk]
		switch c {
		case ClassGarbage:
			out = append(out, Violation{KindGarbage, blk, "neither zero nor one of our blocks"})
		case ClassTorn:
			d := "header says gen " + fmt.Sprint(h.Gen) + " writer " + fmt.Sprint(h.Writer)
			if from, to, ok := TornSpan(b); ok {
				d += fmt.Sprintf("; payload differs from byte %d to %d of %d", from, to, bs)
			}
			out = append(out, Violation{KindTorn, blk, d})
		case ClassZero:
			if initialSuperseded(list, readStart) {
				out = append(out, Violation{KindLost, blk, "zeroes where a write acknowledged before the read must be"})
			}
		case ClassOK:
			if h.FileID != t.fileID || h.Offset != uint64(blk)*uint64(bs) {
				out = append(out, Violation{KindMisplaced, blk,
					fmt.Sprintf("holds file %d offset %d (gen %d writer %d)", h.FileID, h.Offset, h.Gen, h.Writer)})
				continue
			}
			var hit *attempt
			for _, a := range list {
				if a.stamp == h.Stamp {
					hit = a
					break
				}
			}
			switch {
			case hit == nil:
				out = append(out, Violation{KindUnexpected, blk,
					fmt.Sprintf("gen %d writer %d was never written to this block", h.Gen, h.Writer)})
			case superseded(list, hit, readStart):
				out = append(out, Violation{KindStale, blk,
					fmt.Sprintf("gen %d writer %d was superseded by a write acknowledged before the read", h.Gen, h.Writer)})
			}
		}
	}
	return out
}

// CheckMissing reports every block in [first, first+n) that an acknowledged
// write covers although the file ended before it (a READ that stopped short,
// or a file that was cut): those are lost.
func (t *Tracker) CheckMissing(readStart uint64, first, n int) []Violation {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Violation
	for blk := first; blk < first+n; blk++ {
		if initialSuperseded(t.blocks[blk], readStart) {
			out = append(out, Violation{KindLost, blk, "past the end of the file where a write acknowledged before the read must be"})
		}
	}
	return out
}

// CheckSize judges a file size (in bytes) read after the writes: a file must
// reach the end of the last acknowledged write (shorter is a loss) and must not
// extend past the last byte any write ever targeted (longer means data was
// written where nobody asked, e.g. a duplicated or misplaced write).
func (t *Tracker) CheckSize(readStart, size uint64) []Violation {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Violation
	bs := uint64(t.blockSize)
	lo, hi := uint64(0), uint64(0)
	for blk, list := range t.blocks {
		end := uint64(blk+1) * bs
		hi = max(hi, end)
		for _, a := range list {
			if a.st == stateAcked && a.end < readStart {
				lo = max(lo, end)
			}
		}
	}
	if size < lo {
		out = append(out, Violation{KindLost, int(size / bs),
			fmt.Sprintf("file size %d is below %d, the end of an acknowledged write", size, lo)})
	}
	if size > hi {
		out = append(out, Violation{KindUnexpected, int(hi / bs),
			fmt.Sprintf("file size %d is past %d, the end of every write ever issued", size, hi)})
	}
	return out
}

// Blocks returns the highest block index any write has touched plus one.
func (t *Tracker) Blocks() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for b := range t.blocks {
		n = max(n, b+1)
	}
	return n
}
