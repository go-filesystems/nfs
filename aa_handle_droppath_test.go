package nfs

import "testing"

// Two objects at one path (the one that was there, and its replacement) are two
// rows under one key. Unlinking one must remove that row and no other, and the
// last one leaves no empty list behind.
//
// The assertions are on the table itself, so a wrong row removed shows as a
// failure here instead of a loop elsewhere.
func TestHandleStoreDropPathRemovesExactlyItsRow(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	h := s.handles
	k := handleKey{export: 7, path: "/p"}
	idA := h.learn(7, "/p", mkObjID(1, 1))
	idB := h.learn(7, "/p", mkObjID(1, 2))
	if idA == idB {
		t.Fatal("two objects, one id")
	}
	h.mu.Lock()
	elA, elB := h.byID[idA], h.byID[idB]
	if len(h.byPath[k]) != 2 {
		h.mu.Unlock()
		t.Fatalf("%d rows under the path, want 2", len(h.byPath[k]))
	}
	h.unlink(elB)
	rows := h.byPath[k]
	h.mu.Unlock()
	if len(rows) != 1 || rows[0] != elA {
		t.Fatalf("after unlinking B the rows are %v, want exactly A", rows)
	}
	h.mu.Lock()
	h.unlink(elA)
	_, left := h.byPath[k]
	h.mu.Unlock()
	if left {
		t.Error("the last row was removed but its key stayed")
	}
}
