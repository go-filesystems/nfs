package nfs

import "testing"

// B is configured over another filesystem at the same export id while A still
// serves. A handle A mints AFTER B's bind must not resolve on B.
func TestBindWhileOldServerServesDoesNotAlias(t *testing.T) {
	st, fsA, fsB := newState(t), newPlain(), newPlain()
	a, ea := shared(t, st, fsA)
	b, eb := shared(t, st, fsB)
	minted, _ := a.attrFor(ea, "/a/f")
	if _, stt := b.attrOf(eb, "/a/f", minted.obj); stt == StatusOK {
		t.Fatal("ALIAS: a handle A minted for fsA:/a/f resolves on B to fsB:/a/f")
	}
	// The cut-off Server's changes are not recorded, and the next Server's are.
	a.handles.gens.forget(ea.id, ea.tok, "/a/g")
	if got, want := b.handles.gens.get(eb.id, eb.tok, "/a/g"), b.handles.gens.get(eb.id, eb.tok, "/a/none"); got != want {
		t.Fatal("a cut-off Server changed the history of the next one")
	}
	b.handles.gens.forget(eb.id, eb.tok, "/a/g")
	if b.handles.gens.get(eb.id, eb.tok, "/a/g") == b.handles.gens.get(eb.id, eb.tok, "/a/none") {
		t.Fatal("the current Server's change was not recorded")
	}
}

// Two Servers on one filesystem value share the history: the second bind keeps
// the token and what the first recorded.
func TestBindSameFilesystemSharesHistory(t *testing.T) {
	st, fsys := newState(t), newPlain()
	a, ea := shared(t, st, fsys)
	b, eb := shared(t, st, fsys)
	if ea.tok != eb.tok {
		t.Fatal("same filesystem, different token")
	}
	a.handles.gens.forget(ea.id, ea.tok, "/a/g")
	if b.handles.gens.get(eb.id, eb.tok, "/a/g") != a.handles.gens.get(ea.id, ea.tok, "/a/g") {
		t.Fatal("history not shared")
	}
}
