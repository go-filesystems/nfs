package nfs

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The guard of the filesystem-lock design, on the syntax tree: formatting,
// comments and blank lines do not matter.

// partner is the release that matches each way of taking fsmu.
var partner = map[string]string{"Lock": "Unlock", "LockIO": "UnlockIO", "LockPath": "UnlockPath"}

// fsmuCall reports whether call is `<recv>.fsmu.<method>()`.
func fsmuCall(call *ast.CallExpr) (recv, method string, ok bool) {
	if len(call.Args) != 0 {
		return "", "", false
	}
	sel, isSel := call.Fun.(*ast.SelectorExpr)
	if !isSel {
		return "", "", false
	}
	field, isSel := sel.X.(*ast.SelectorExpr)
	if !isSel || field.Sel.Name != "fsmu" {
		return "", "", false
	}
	return types.ExprString(field.X), sel.Sel.Name, true
}

func fsmuStmt(st ast.Stmt) (recv, method string, ok bool) {
	switch s := st.(type) {
	case *ast.ExprStmt:
		if c, isCall := s.X.(*ast.CallExpr); isCall {
			return fsmuCall(c)
		}
	case *ast.DeferStmt:
		return fsmuCall(s.Call)
	}
	return "", "", false
}

// swapRestore reports whether call is `func() { ...; <r>.fsmu.UnlockIO();
// <r>.fsmu.Lock() }()` and returns the closing Lock statement.
func swapRestore(call *ast.CallExpr) (recv string, closing ast.Stmt, ok bool) {
	fl, isLit := call.Fun.(*ast.FuncLit)
	if !isLit || len(fl.Body.List) < 2 {
		return "", nil, false
	}
	l := fl.Body.List
	r1, a, ok1 := fsmuStmt(l[len(l)-2])
	r2, b, ok2 := fsmuStmt(l[len(l)-1])
	if !ok1 || !ok2 || a != "UnlockIO" || b != "Lock" || r1 != r2 {
		return "", nil, false
	}
	return r1, l[len(l)-1], true
}

// bareFsmuLocks returns a description of every way of taking fsmu (Lock,
// LockIO, LockPath, as a call or as a method value) that is not taken through
// the call. It is allowed only
//   - with `defer <same receiver>.fsmu.<matching release>()` as the very next
//     statement of the same block (it unwinds by itself), or
//   - in nfsproc.go, as the ReadAt window: LockIO followed by a deferred func
//     literal that ends with UnlockIO(); Lock() on the same receiver, and
//     that closing Lock().
func bareFsmuLocks(fset *token.FileSet, file *ast.File, name string) []string {
	var bad []string
	report := func(pos token.Pos, what string) {
		bad = append(bad, fmt.Sprintf("%s:%d: %s; take it with s.lockFS(c) / s.lockFSIO(c) so a panic releases it",
			name, fset.Position(pos).Line, what))
	}
	allowedRestore := map[ast.Stmt]bool{}
	callFun := map[ast.Expr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if x, ok := n.(*ast.CallExpr); ok {
			callFun[x.Fun] = true
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		// A method value (lock := s.fsmu.Lock) hides the call from the rules
		// below.
		if sel, ok := n.(*ast.SelectorExpr); ok && !callFun[sel] {
			if f, ok := sel.X.(*ast.SelectorExpr); ok && f.Sel.Name == "fsmu" && partner[sel.Sel.Name] != "" {
				report(sel.Pos(), "method value of fsmu."+sel.Sel.Name)
			}
		}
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
			if lb, ok := st.(*ast.LabeledStmt); ok {
				st = lb.Stmt
			}
			recv, m, ok := fsmuStmt(st)
			if _, isExpr := st.(*ast.ExprStmt); !isExpr || !ok || partner[m] == "" {
				continue
			}
			if allowedRestore[st] {
				continue
			}
			if i+1 < len(list) {
				switch d := list[i+1].(type) {
				case *ast.DeferStmt:
					if r, um, ok := fsmuCall(d.Call); ok && r == recv && um == partner[m] {
						continue
					}
					if wr, closing, ok := swapRestore(d.Call); ok && name == "nfsproc.go" && m == "LockIO" && wr == recv {
						// The closing Lock is accepted only as the end of the swap
						// literal deferred right after the LockIO it restores.
						allowedRestore[closing] = true
						continue
					}
				}
			}
			report(st.Pos(), "bare "+m)
		}
		return true
	})
	return bad
}

// procTables inspects a file's `map[uint32]rpc.Proc{...}` literals: it returns
// the names of the methods registered through shared(...), exclusive(...) or
// s.releasing(...), and describes every other entry (a bare method, which a
// panic would leave holding the lock) except a func literal and the names in
// exempt.
func procTables(fset *token.FileSet, file *ast.File, exempt map[string]bool) (registered map[string]bool, bare []string) {
	registered = map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		mt, ok := cl.Type.(*ast.MapType)
		if !ok || types.ExprString(mt.Value) != "rpc.Proc" {
			return true
		}
		for _, el := range cl.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			switch v := kv.Value.(type) {
			case *ast.FuncLit:
				continue
			case *ast.CallExpr:
				fn := types.ExprString(v.Fun)
				if (fn == "shared" || fn == "exclusive" || fn == "s.releasing") && len(v.Args) == 1 {
					if sel, ok := v.Args[0].(*ast.SelectorExpr); ok {
						registered[sel.Sel.Name] = true
						continue
					}
				}
			case *ast.SelectorExpr:
				if exempt[v.Sel.Name] {
					continue
				}
			}
			bare = append(bare, fmt.Sprintf("%s:%d: %s is registered without releasing",
				fset.Position(kv.Pos()).Filename, fset.Position(kv.Pos()).Line, types.ExprString(kv.Value)))
		}
		return true
	})
	return registered, bare
}

// lockFSCallers returns the names of the functions that call lockFS or
// lockFSIO directly.
func lockFSCallers(file *ast.File) []string {
	var names []string
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		found := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if s := types.ExprString(c.Fun); s == "s.lockFS" || s == "s.lockFSIO" {
					found = true
				}
			}
			return !found
		})
		if found {
			names = append(names, fd.Name.Name)
		}
	}
	return names
}

func parseSrc(t *testing.T, name, src string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return fset, f
}

func scanFsmu(t *testing.T, name, src string) []string {
	t.Helper()
	fset, f := parseSrc(t, name, src)
	return bareFsmuLocks(fset, f, name)
}

// unwrappedCallers is the verdict of the "every lockFS caller runs under
// releasing" rule over parsed files: the functions that take the lock through
// the call and are neither registered through a wrapper nor a listed helper
// (a function only ever called from a registered one), plus the bare table
// entries.
func unwrappedCallers(fset *token.FileSet, files []*ast.File, exempt, helpers map[string]bool) []string {
	registered := map[string]bool{}
	var out []string
	for _, f := range files {
		r, bare := procTables(fset, f, exempt)
		for k := range r {
			registered[k] = true
		}
		out = append(out, bare...)
	}
	for _, f := range files {
		for _, n := range lockFSCallers(f) {
			if !registered[n] && !helpers[n] {
				out = append(out, n+" takes the filesystem lock through the call but is not registered through shared/exclusive/releasing")
			}
		}
	}
	sort.Strings(out)
	return out
}

// Mount procedures that take no lock themselves and are registered bare.
var unlockedMountProcs = map[string]bool{"procDump": true, "procUmnt": true, "procUmntAll": true, "procExport": true}

// Functions that call lockFS but are not procedures: each is called only from
// a registered one. Adding to this list is a decision.
var lockHelpers = map[string]bool{
	"readdirCommon": true, // shared body of procReaddir and procReaddirPlus
}

func parsedSources(t *testing.T) (*token.FileSet, []*ast.File, []string) {
	t.Helper()
	sourcesHere(t) // skips on an emulated target; a native run still fails below if nothing was checked
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	var kept []string
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		kept = append(kept, n)
	}
	if len(files) == 0 {
		t.Fatal("no source file was checked")
	}
	return fset, files, kept
}

// TestFsmuIsTakenThroughTheCall is the guard of the design: a bare
// s.fsmu.Lock()/LockIO()/LockPath() records nothing on the call, so a panic
// under it would hang the server again. Outside fshold.go, a bare lock is
// allowed only with a deferred matching Unlock on the next statement (it
// unwinds by itself), and the ReadAt window of readAt, which swaps and
// restores under defer.
func TestFsmuIsTakenThroughTheCall(t *testing.T) {
	fset, files, names := parsedSources(t)
	for i, f := range files {
		if names[i] == "fshold.go" {
			continue
		}
		for _, e := range bareFsmuLocks(fset, f, names[i]) {
			t.Error(e)
		}
	}
}

// TestLockFSCallersRunUnderReleasing: lockFS records the hold on the call so
// that releasing can put it back after a panic; a caller that is not wrapped
// by releasing would leave the lock held.
func TestLockFSCallersRunUnderReleasing(t *testing.T) {
	fset, files, _ := parsedSources(t)
	for _, e := range unwrappedCallers(fset, files, unlockedMountProcs, lockHelpers) {
		t.Error(e)
	}
}

// TestFsmuGuardMatchesTheTreeNotTheText proves the guard on small sources: a
// reformatted equivalent passes, and each real removal fails.
func TestFsmuGuardMatchesTheTreeNotTheText(t *testing.T) {
	const pre = "package nfs\nfunc (s *Server) f() {\n"
	for _, tc := range []struct {
		name, file, src string
		bad             int
	}{
		{"deferred, plain", "x.go", pre + "s.fsmu.Lock()\ndefer s.fsmu.Unlock()\n}", 0},
		{"deferred, blank line and comment between", "x.go", pre + "\ts.fsmu.Lock()\n\n\t// released below\n\tdefer   s.fsmu.Unlock( )\n}", 0},
		{"deferred, other receiver name", "x.go", pre + "x.fsmu.LockIO(); defer x.fsmu.UnlockIO()\n}", 0},
		{"deferred LockPath", "x.go", pre + "s.fsmu.LockPath()\ndefer s.fsmu.UnlockPath()\n}", 0},
		{"mutant: deferred Unlock removed", "x.go", pre + "s.fsmu.Lock()\ns.work()\n}", 1},
		{"mutant: Unlock not deferred", "x.go", pre + "s.fsmu.Lock()\ns.fsmu.Unlock()\n}", 1},
		{"mutant: deferred Unlock of the wrong side", "x.go", pre + "s.fsmu.LockIO()\ndefer s.fsmu.Unlock()\n}", 1},
		{"mutant: Lock last in a block", "x.go", pre + "s.fsmu.Lock()\n}", 1},
		{"mutant: LockPath bare", "x.go", pre + "s.fsmu.LockPath()\ns.work()\n}", 1},
		{"mutant: deferred Unlock of another receiver", "x.go", pre + "s.fsmu.Lock()\ndefer t.fsmu.Unlock()\n}", 1},
		{"mutant: method value", "x.go", pre + "lock := s.fsmu.Lock\nlock()\ns.work()\n}", 1},
		{"mutant: labeled bare Lock", "x.go", pre + "L:\ns.fsmu.Lock()\ns.work()\ngoto L\n}", 1},
		{"mutant: UnlockIO; Lock ending an if body, no defer", "nfsproc.go",
			pre + "if s.x {\ns.fsmu.UnlockIO()\ns.fsmu.Lock()\n}\ns.work()\n}", 1},
		{"window: restore under defer", "nfsproc.go",
			pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\ns.fsmu.UnlockIO()\ns.fsmu.Lock()\n}()\n}", 0},
		{"window outside nfsproc.go", "other.go",
			pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\ns.fsmu.UnlockIO()\ns.fsmu.Lock()\n}()\n}", 2},
		{"mutant window: the deferred restore no longer ends with Lock", "nfsproc.go",
			pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\ns.fsmu.UnlockIO()\n}()\n}", 1},
		{"mutant window: restore on another receiver", "nfsproc.go",
			pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\nt.fsmu.UnlockIO()\nt.fsmu.Lock()\n}()\n}", 2},
		{"mutant window: swap literal deferred with no LockIO before it", "nfsproc.go",
			pre + "s.work()\ndefer func() {\ns.fsmu.UnlockIO()\ns.fsmu.Lock()\n}()\n}", 1},
		{"mutant window: swap statements in an if inside the deferred literal", "nfsproc.go",
			pre + "s.fsmu.Unlock()\ns.fsmu.LockIO()\ndefer func() {\nif s.n > 0 {\ns.fsmu.UnlockIO()\ns.fsmu.Lock()\n}\n}()\n}", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanFsmu(t, tc.file, tc.src); len(got) != tc.bad {
				t.Fatalf("got %d findings %v, want %d", len(got), got, tc.bad)
			}
		})
	}
}

// TestLockFSGuardMutants: the registration rule fails on a caller that no
// wrapper covers, and on a bare table entry.
func TestLockFSGuardMutants(t *testing.T) {
	const good = `package nfs
func (s *Server) table() map[uint32]rpc.Proc {
	return map[uint32]rpc.Proc{
		0: func(*rpc.Call) rpc.Status { return 0 },
		1: shared(s.procA),
		2: s.releasing(s.procB),
		3: s.procDump,
	}
}
func (s *Server) procA(c *rpc.Call) rpc.Status { s.lockFS(c); return 0 }
func (s *Server) procB(c *rpc.Call) rpc.Status { s.lockFSIO(c); return 0 }
func (s *Server) procDump(c *rpc.Call) rpc.Status { return 0 }
`
	run := func(src string) []string {
		fset, f := parseSrc(t, "x.go", src)
		return unwrappedCallers(fset, []*ast.File{f}, unlockedMountProcs, nil)
	}
	if got := run(good); len(got) != 0 {
		t.Fatalf("the good source was refused: %v", got)
	}
	for name, src := range map[string]string{
		"mutant: procA registered bare":   strings.Replace(good, "shared(s.procA)", "s.procA", 1),
		"mutant: procB wrapper removed":   strings.Replace(good, "s.releasing(s.procB)", "s.procB", 1),
		"mutant: caller never registered": good + "func (s *Server) procC(c *rpc.Call) rpc.Status { s.lockFS(c); return 0 }\n",
	} {
		if got := run(src); len(got) == 0 {
			t.Errorf("%s: the guard accepted it", name)
		}
	}
}
