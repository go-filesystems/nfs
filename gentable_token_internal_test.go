package nfs

import "testing"

func tokTable() *genTable {
	g := &genTable{}
	g.init(0x1234)
	return g
}

// A call with a token that is not the export's binding reads its own base and
// never an entry of the current binding.
func TestGenTableStaleTokenReadsItsOwnBase(t *testing.T) {
	g := tokTable()
	tokA := g.bind(1, newPlain())
	tokB := g.bind(1, newPlain())
	if tokA == tokB {
		t.Fatal("two filesystem values, one token")
	}
	g.forget(1, tokB, "/a")
	cur := g.get(1, tokB, "/a")
	if cur == g.base(1, g.ex[1], tokB) {
		t.Fatal("forget stored nothing for the current binding")
	}
	stale := g.get(1, tokA, "/a")
	if stale == cur {
		t.Fatal("a stale token read the entry of the current binding")
	}
	if want := g.base(1, g.ex[1], tokA); stale != want {
		t.Fatalf("stale token read %x, want its own base %x", stale, want)
	}
}

// A table nobody changed answers the base, and allocates nothing for it.
func TestGenTableUnknownExportReadsBase(t *testing.T) {
	g := tokTable()
	if got, want := g.get(5, 0, "/p"), g.base(5, nil, 0); got != want {
		t.Fatalf("get %x, want base %x", got, want)
	}
	if got, want := g.get(5, 9, "/p"), g.base(5, nil, 9); got != want {
		t.Fatalf("get with a token %x, want base %x", got, want)
	}
	if len(g.ex) != 0 {
		t.Fatal("a read allocated a table")
	}
}

// A token that never bound the export changes nothing; token zero (a table
// never bound) does.
func TestGenTableChangesNeedTheBindingToken(t *testing.T) {
	g := tokTable()
	g.forget(5, 9, "/p")
	g.move(5, 9, "/p", "/q", false)
	if len(g.ex) != 0 {
		t.Fatal("a token that never bound the export created a table")
	}
	g.forget(5, 0, "/p")
	if len(g.ex) != 1 {
		t.Fatal("token zero did not create the table of an unbound export")
	}
	if g.get(5, 0, "/p") == g.base(5, g.ex[5], 0) {
		t.Fatal("token zero: forget stored nothing")
	}

	tok := g.bind(7, newPlain())
	g.forget(7, tok, "/x")
	x, y := g.get(7, tok, "/x"), g.get(7, tok, "/y")
	g.move(7, tok+1, "/x", "/y", false) // not the binding
	if g.get(7, tok, "/x") != x || g.get(7, tok, "/y") != y {
		t.Fatal("a move under a stale token changed the table")
	}
	g.move(7, tok, "/x", "/y", false)
	if g.get(7, tok, "/x") == x {
		t.Fatal("a move under the binding token changed nothing")
	}
}

// The identity a handle row must show: its own, or the one a RENAME gave it.
func TestHandleEntryObj(t *testing.T) {
	var id handleID
	id[pathIDSize] = 7
	en := &handleEntry{id: id}
	own := objID(id[pathIDSize:])
	if en.obj() != own {
		t.Fatal("a row without cur must show the identity it was minted with")
	}
	var cur objID
	cur[0] = 9
	en.cur, en.hasCur = cur, true
	if en.obj() != cur || en.obj() == own {
		t.Fatal("a row with cur must show cur")
	}
}
