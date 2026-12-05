package nfs

import "testing"

// The lazy allocation in genTable.of and genExport.put: the first mutation
// builds the tables, and later ones reuse them without losing what is there.
//
// This file sorts first on purpose, and the test turns a nil-map panic into a
// failure: with a guard gone the first mutation would otherwise crash the whole
// binary from another test, and no assertion would say what the guard is for.
func TestGenTableLazyTablesAreKept(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("a lazily allocated table was used before it existed: %v", r)
		}
	}()
	var tab genTable
	x := tab.of(7)
	if x == nil || tab.ex == nil || tab.ex[7] != x {
		t.Fatal("first of() did not register the export table")
	}
	if tab.of(7) != x {
		t.Error("second of() replaced the export table")
	}
	if tab.of(8) == x {
		t.Error("another export shares a table")
	}
	x.put("/a/b", 1)
	x.put("/a/c", 2)
	if len(x.under["/a"]) != 2 || len(x.under["/"]) != 2 {
		t.Errorf("under: /a=%d /=%d, want 2 and 2", len(x.under["/a"]), len(x.under["/"]))
	}
	if x.m["/a/b"] != 1 || x.m["/a/c"] != 2 {
		t.Error("an entry was lost")
	}
}
