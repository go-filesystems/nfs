package nfs_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// fsmuCall reports whether call is `<x>.fsmu.<method>()` and returns the
// method name.
func fsmuCall(call *ast.CallExpr) (method string, ok bool) {
	if len(call.Args) != 0 {
		return "", false
	}
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if !isSel {
		return "", false
	}
	field, isSel := sel.X.(*ast.SelectorExpr)
	if !isSel || field.Sel.Name != "fsmu" {
		return "", false
	}
	return sel.Sel.Name, true
}

func fsmuStmt(st ast.Stmt) (method string, ok bool) {
	switch s := st.(type) {
	case *ast.ExprStmt:
		if c, isCall := s.X.(*ast.CallExpr); isCall {
			return fsmuCall(c)
		}
	case *ast.DeferStmt:
		return fsmuCall(s.Call)
	}
	return "", false
}

// bareFsmuLocks parses one source file and returns a description of every
// s.fsmu.Lock()/LockIO() that is not taken through the call. It is allowed
// only
//   - with `defer <x>.fsmu.Unlock()` / `UnlockIO()` as the very next statement
//     of the same block (it unwinds by itself), or
//   - in nfsproc.go, as the ReadAt window: LockIO followed by a deferred
//     func literal that ends with UnlockIO(); Lock(), or that func literal's
//     own closing Lock() after UnlockIO().
//
// It works on the syntax tree, so formatting, comments and blank lines do not
// matter.
func bareFsmuLocks(fset *token.FileSet, file *ast.File, name string) []string {
	var bad []string
	ast.Inspect(file, func(n ast.Node) bool {
		var list []ast.Stmt
		switch b := n.(type) {
		case *ast.BlockStmt:
			list = b.List
		case *ast.CaseClause:
			list = b.Body
		case *ast.CommClause:
			list = b.Body
		}
		for i, st := range list {
			m, ok := fsmuStmt(st)
			if _, isExpr := st.(*ast.ExprStmt); !isExpr || !ok || (m != "Lock" && m != "LockIO") {
				continue
			}
			var next ast.Stmt
			if i+1 < len(list) {
				next = list[i+1]
			}
			if d, isDefer := next.(*ast.DeferStmt); isDefer {
				if um, ok := fsmuCall(d.Call); ok && ((m == "Lock" && um == "Unlock") || (m == "LockIO" && um == "UnlockIO")) {
					continue
				}
				if name == "nfsproc.go" && m == "LockIO" && endsWithSwap(d.Call) {
					continue
				}
			}
			if name == "nfsproc.go" && m == "Lock" && i > 0 && i == len(list)-1 {
				if pm, ok := fsmuStmt(list[i-1]); ok && pm == "UnlockIO" {
					continue
				}
			}
			bad = append(bad, fmt.Sprintf("%s:%d: bare %s; take it with s.lockFS(c) / s.lockFSIO(c) so a panic releases it",
				name, fset.Position(st.Pos()).Line, m))
		}
		return true
	})
	return bad
}

// endsWithSwap reports whether call is `func() { ...; UnlockIO(); Lock() }()`.
func endsWithSwap(call *ast.CallExpr) bool {
	fl, ok := call.Fun.(*ast.FuncLit)
	if !ok || len(fl.Body.List) < 2 {
		return false
	}
	l := fl.Body.List
	a, ok1 := fsmuStmt(l[len(l)-2])
	b, ok2 := fsmuStmt(l[len(l)-1])
	return ok1 && ok2 && a == "UnlockIO" && b == "Lock"
}

func scanFsmu(t *testing.T, name, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return bareFsmuLocks(fset, f, name)
}

// TestFsmuIsTakenThroughTheCall is the guard of the design: a bare
// s.fsmu.Lock()/LockIO() records nothing on the call, so a panic under it
// would hang the server again. Outside fshold.go, a bare Lock is allowed only
// with a deferred Unlock on the next statement (it unwinds by itself), and the
// ReadAt window of readAt, which swaps and restores under defer.
func TestFsmuIsTakenThroughTheCall(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "fshold.go" {
			continue
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, e := range bareFsmuLocks(fset, af, f) {
			t.Error(e)
		}
	}
	if checked == 0 {
		t.Fatal("no source file was checked")
	}
}

// TestFsmuGuardMatchesTheTreeNotTheText proves the guard on small sources: a
// reformatted equivalent passes, and each real removal fails.
func TestFsmuGuardMatchesTheTreeNotTheText(t *testing.T) {
	const pre = "package nfs\nfunc (s *Server) f() {\n"
	for _, tc := range []struct {
		name, src string
		bad       int
	}{
		{"deferred, plain", pre + "s.fsmu.Lock()\ndefer s.fsmu.Unlock()\n}", 0},
		{"deferred, blank line and comment between", pre + "\ts.fsmu.Lock()\n\n\t// released below\n\tdefer   s.fsmu.Unlock( )\n}", 0},
		{"deferred, other receiver name", pre + "x.fsmu.LockIO(); defer x.fsmu.UnlockIO()\n}", 0},
		{"mutant: deferred Unlock removed", pre + "s.fsmu.Lock()\ns.work()\n}", 1},
		{"mutant: Unlock not deferred", pre + "s.fsmu.Lock()\ns.fsmu.Unlock()\n}", 1},
		{"mutant: deferred Unlock of the wrong side", pre + "s.fsmu.LockIO()\ndefer s.fsmu.Unlock()\n}", 1},
		{"mutant: Lock last in a block", pre + "s.fsmu.Lock()\n}", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanFsmu(t, "x.go", tc.src); len(got) != tc.bad {
				t.Fatalf("got %d findings %v, want %d", len(got), got, tc.bad)
			}
		})
	}
	// The window is allowed in nfsproc.go only.
	const window = pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\ns.fsmu.UnlockIO()\ns.fsmu.Lock()\n}()\n}"
	if got := scanFsmu(t, "nfsproc.go", window); len(got) != 0 {
		t.Fatalf("the ReadAt window in nfsproc.go was refused: %v", got)
	}
	if got := scanFsmu(t, "other.go", window); len(got) != 2 {
		t.Fatalf("the window elsewhere: got %v, want 2 findings", got)
	}
	// A mutant window: the deferred restore no longer ends with Lock.
	mut := pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\ns.fsmu.UnlockIO()\n}()\n}"
	if got := scanFsmu(t, "nfsproc.go", mut); len(got) != 1 {
		t.Fatalf("mutant window: got %v, want 1 finding", got)
	}
}
