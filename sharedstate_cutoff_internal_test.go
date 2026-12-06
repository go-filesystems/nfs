package nfs

import "testing"

// Previous finding #1, re-run at the new head.
func TestReview2BindWhileOldServerServes(t *testing.T) {
	st, fsA, fsB := newState(t), newPlain(), newPlain()
	a, ea := shared(t, st, fsA)
	b, eb := shared(t, st, fsB)
	minted, _ := a.attrFor(ea, "/a/f")
	if _, stt := b.attrOf(eb, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("ALIAS: handle A minted after B's bind resolves on B")
	}
}

// removeCreate stands for a REMOVE then a CREATE of path through s.
func removeCreate(s *Server, e *export, path string) {
	s.handles.gens.forget(e.id, e.tok, path)
	s.handles.gens.forget(e.id, e.tok, path)
}

// Control: an uncut Server refuses the deleted object's handle.
func TestReview2ControlRemoveCreateIsStale(t *testing.T) {
	st := newState(t)
	a, ea := shared(t, st, newPlain())
	minted, _ := a.attrFor(ea, "/a/f")
	removeCreate(a, ea, "/a/f")
	if _, stt := a.attrOf(ea, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("control failed: uncut Server accepts deleted object's handle")
	}
}

// (a) A cut off by B's bind still serves its OLD filesystem. A REMOVE then
// CREATE on A is no longer recorded: the old handle resolves to the new file.
func TestReview2CutOffServerRemoveCreateAliases(t *testing.T) {
	st := newState(t)
	a, ea := shared(t, st, newPlain())
	_, _ = shared(t, st, newPlain()) // B binds another fs: A is cut off
	minted, _ := a.attrFor(ea, "/a/f")
	removeCreate(a, ea, "/a/f")
	if _, stt := a.attrOf(ea, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("ALIAS on cut-off Server: handle of the removed /a/f resolves to the re-created file")
	}
}

// (a') Prune while A still serves the export: A's recorded history is dropped,
// /a/f falls back to the base a pre-change handle carried.
func TestReview2PruneWhileServingAliases(t *testing.T) {
	st := newState(t)
	a, ea := shared(t, st, newPlain())
	minted, _ := a.attrFor(ea, "/a/f")
	removeCreate(a, ea, "/a/f")
	if _, stt := a.attrOf(ea, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("control failed before prune")
	}
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Export("/other", newPlain()); err != nil {
		t.Fatal(err)
	}
	if err := c.SetHandleState(st); err != nil {
		t.Fatal(err)
	}
	if n := st.Prune(c); n != 1 {
		t.Fatalf("Prune dropped %d", n)
	}
	if _, stt := a.attrOf(ea, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("ALIAS after Prune: A (still serving) resolves the removed /a/f handle to the re-created file")
	}
}

// (a”) Same as (a') but A is cut off by a rebind of the same id to another
// fs AFTER the prune: no new history recorded either.
func TestReview2PrunedThenCutOffRemoveCreate(t *testing.T) {
	st := newState(t)
	a, ea := shared(t, st, newPlain())
	c, _ := New()
	_ = c.Export("/other", newPlain())
	_ = c.SetHandleState(st)
	st.Prune(c)
	minted, _ := a.attrFor(ea, "/a/f")
	removeCreate(a, ea, "/a/f")
	if _, stt := a.attrOf(ea, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("ALIAS: pruned-but-serving Server records nothing")
	}
}
