package nfs

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// FuzzResolve decodes arbitrary bytes as a file handle. Whatever the input:
// it must not panic; it is accepted only if it is byte for byte a handle this
// store minted (the MAC covers every field, including the object id); and the
// only thing answered stale without a MAC is the previous layout's magic, at
// the right length.
func FuzzResolve(f *testing.F) {
	key := bytes.Repeat([]byte{0x5a}, HandleKeySize)
	s := newHandleStoreWith(key, 1)
	minted := map[string]bool{}
	for _, path := range []string{"/", "/a", "/a/b"} {
		for _, obj := range []objID{{}, mkObjID(7, 1), mkObjID(7, 2)} {
			h := s.Handle(1, path, obj)
			minted[string(h)] = true
			f.Add(h)
			// A flipped bit in each field.
			for _, off := range []int{0, offExport, offPath, offObj, offMAC} {
				c := bytes.Clone(h)
				c[off] ^= 0x01
				f.Add(c)
			}
			// The previous layout's magic over a real handle.
			c := bytes.Clone(h)
			binary.BigEndian.PutUint32(c[0:4], handleMagicV4)
			f.Add(c)
		}
	}
	f.Add([]byte{})
	f.Add(make([]byte, handleSize-1))
	f.Add(make([]byte, handleSize+1))
	f.Add(make([]byte, 64))

	f.Fuzz(func(t *testing.T, h []byte) {
		k, obj, stale, ok := s.Resolve(h)
		switch {
		case ok:
			if stale || !minted[string(h)] {
				t.Fatalf("Resolve accepted (stale=%v) a handle this store never minted: %x", stale, h)
			}
		case stale:
			// Nothing here was minted and then forgotten, so the only stale
			// answer left is the previous layout, which names nothing.
			if len(h) != handleSize || binary.BigEndian.Uint32(h[0:4]) != handleMagicV4 || k != (handleKey{}) || obj != (objID{}) {
				t.Fatalf("stale answer for something that is not the previous layout: %x", h)
			}
		default:
			if minted[string(h)] {
				t.Fatalf("Resolve refused a handle it minted: %x", h)
			}
		}
	})
}
