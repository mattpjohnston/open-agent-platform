// Command codemod applies and verifies AST-based Go code transformations without regexes.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type ruleDef struct {
	Name        string
	Description string
	Apply       func(fset *token.FileSet, file *ast.File, relPath string) bool
}

func rules() []ruleDef {
	return []ruleDef{
		{
			Name:        "errors-is",
			Description: "Rewrite direct `err == security.Err*` and `!=` comparisons to `errors.Is`",
			Apply:       applyErrorsIsRule,
		},
		{
			Name:        "no-raw-math-rand",
			Description: "Upgrade production `math/rand` imports to `math/rand/v2`",
			Apply:       applyNoRawMathRandRule,
		},
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fsFlags := flag.NewFlagSet("codemod", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	listFlag := fsFlags.Bool("list", false, "list available AST codemod rules")
	ruleName := fsFlags.String("rule", "all", "codemod rule name or 'all'")
	checkMode := fsFlags.Bool("check", false, "fail if any file requires codemod changes")
	applyMode := fsFlags.Bool("apply", false, "write AST codemod changes in place")
	rootDir := fsFlags.String("root", ".", "repository root directory")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if *listFlag {
		for _, r := range rules() {
			_, _ = fmt.Fprintf(os.Stdout, "%s\t%s\n", r.Name, r.Description)
		}
		return 0
	}
	if !*checkMode && !*applyMode {
		*checkMode = true
	}

	selected, err := selectRules(*ruleName)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 2
	}

	changed, err := processRoot(*rootDir, selected, *applyMode)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "codemod error: %v\n", err)
		return 1
	}

	sort.Strings(changed)
	for _, p := range changed {
		if *applyMode {
			_, _ = fmt.Fprintf(os.Stdout, "codemod updated: %s\n", p)
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "codemod needed: %s\n", p)
		}
	}
	if *checkMode && len(changed) > 0 {
		return 1
	}
	return 0
}

func selectRules(name string) ([]ruleDef, error) {
	all := rules()
	if name == "" || name == "all" {
		return all, nil
	}
	for _, r := range all {
		if r.Name == name {
			return []ruleDef{r}, nil
		}
	}
	return nil, fmt.Errorf("unknown codemod rule %q", name)
}

func processRoot(root string, selected []ruleDef, writeChanges bool) ([]string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var changed []string
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, rerr := filepath.Rel(absRoot, p)
		if rerr != nil {
			return rerr
		}
		relSlash := filepath.ToSlash(rel)

		fset := token.NewFileSet()
		file, perr := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if perr != nil {
			return perr
		}
		modified := false
		for _, r := range selected {
			if r.Apply(fset, file, relSlash) {
				modified = true
			}
		}
		if !modified {
			return nil
		}
		var out bytes.Buffer
		if ferr := format.Node(&out, fset, file); ferr != nil {
			return ferr
		}
		orig, rerr := os.ReadFile(p) //nolint:gosec // CLI tool inspects target workspace Go source files (2026-12-10)
		if rerr != nil {
			return rerr
		}
		if bytes.Equal(orig, out.Bytes()) {
			return nil
		}
		changed = append(changed, relSlash)
		if writeChanges {
			if werr := os.WriteFile(p, out.Bytes(), 0o600); werr != nil { //nolint:gosec // CLI tool applies formatted AST rewrite when --apply is set (2026-12-10)
				return werr
			}
		}
		return nil
	})
	return changed, walkErr
}

func applyNoRawMathRandRule(_ *token.FileSet, file *ast.File, relPath string) bool {
	if strings.HasSuffix(relPath, "_test.go") {
		return false
	}
	changed := false
	for _, imp := range file.Imports {
		if imp.Path != nil && imp.Path.Value == `"math/rand"` {
			imp.Path.Value = `"math/rand/v2"`
			changed = true
		}
	}
	return changed
}

func applyErrorsIsRule(_ *token.FileSet, file *ast.File, _ string) bool {
	changed := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if rewriteBlock(fn.Body) {
			changed = true
		}
	}
	if changed {
		ensureImport(file, "errors")
	}
	return changed
}

func rewriteBlock(blk *ast.BlockStmt) bool {
	if blk == nil {
		return false
	}
	changed := false
	for _, stmt := range blk.List {
		if rewriteStmt(stmt) {
			changed = true
		}
	}
	return changed
}

func rewriteStmt(stmt ast.Stmt) bool {
	if stmt == nil {
		return false
	}
	changed := false
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		return rewriteBlock(s)
	case *ast.IfStmt:
		if rewriteStmt(s.Init) {
			changed = true
		}
		if rewriteExprSlot(&s.Cond) {
			changed = true
		}
		if rewriteBlock(s.Body) {
			changed = true
		}
		if rewriteStmt(s.Else) {
			changed = true
		}
	case *ast.ForStmt:
		if rewriteStmt(s.Init) {
			changed = true
		}
		if rewriteExprSlot(&s.Cond) {
			changed = true
		}
		if rewriteStmt(s.Post) {
			changed = true
		}
		if rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.RangeStmt:
		if rewriteExprSlot(&s.X) {
			changed = true
		}
		if rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.SwitchStmt:
		if rewriteStmt(s.Init) {
			changed = true
		}
		if rewriteExprSlot(&s.Tag) {
			changed = true
		}
		if rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.CaseClause:
		for i := range s.List {
			if rewriteExprSlot(&s.List[i]) {
				changed = true
			}
		}
		for _, sub := range s.Body {
			if rewriteStmt(sub) {
				changed = true
			}
		}
	case *ast.AssignStmt:
		for i := range s.Rhs {
			if rewriteExprSlot(&s.Rhs[i]) {
				changed = true
			}
		}
	case *ast.ReturnStmt:
		for i := range s.Results {
			if rewriteExprSlot(&s.Results[i]) {
				changed = true
			}
		}
	case *ast.ExprStmt:
		if rewriteExprSlot(&s.X) {
			changed = true
		}
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return false
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i := range vs.Values {
				if rewriteExprSlot(&vs.Values[i]) {
					changed = true
				}
			}
		}
	case *ast.DeferStmt:
		if s.Call != nil {
			var e ast.Expr = s.Call
			if rewriteExprSlot(&e) {
				changed = true
			}
		}
	case *ast.GoStmt:
		if s.Call != nil {
			var e ast.Expr = s.Call
			if rewriteExprSlot(&e) {
				changed = true
			}
		}
	}
	return changed
}

func rewriteExprSlot(slot *ast.Expr) bool {
	if slot == nil || *slot == nil {
		return false
	}
	changed := false
	switch e := (*slot).(type) {
	case *ast.ParenExpr:
		if rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.UnaryExpr:
		if rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.CallExpr:
		for i := range e.Args {
			if rewriteExprSlot(&e.Args[i]) {
				changed = true
			}
		}
	case *ast.FuncLit:
		if rewriteBlock(e.Body) {
			changed = true
		}
	case *ast.BinaryExpr:
		if rewriteExprSlot(&e.X) {
			changed = true
		}
		if rewriteExprSlot(&e.Y) {
			changed = true
		}
		if replacement, ok := convertSecuritySentinelCompare(e); ok {
			*slot = replacement
			return true
		}
	}
	return changed
}

func convertSecuritySentinelCompare(bin *ast.BinaryExpr) (ast.Expr, bool) {
	if bin.Op != token.EQL && bin.Op != token.NEQ {
		return nil, false
	}
	var errArg, target ast.Expr
	switch {
	case isSecurityErrSentinel(bin.Y) && !isNilIdent(bin.X):
		errArg = bin.X
		target = bin.Y
	case isSecurityErrSentinel(bin.X) && !isNilIdent(bin.Y):
		errArg = bin.Y
		target = bin.X
	default:
		return nil, false
	}
	call := &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X:   ast.NewIdent("errors"),
			Sel: ast.NewIdent("Is"),
		},
		Args: []ast.Expr{errArg, target},
	}
	if bin.Op == token.NEQ {
		return &ast.UnaryExpr{Op: token.NOT, X: call}, true
	}
	return call, true
}

func isSecurityErrSentinel(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "security" && strings.HasPrefix(sel.Sel.Name, "Err")
}

func isNilIdent(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "nil"
}

func ensureImport(file *ast.File, pkgPath string) {
	quoted := `"` + pkgPath + `"`
	for _, imp := range file.Imports {
		if imp.Path != nil && imp.Path.Value == quoted {
			return
		}
	}
	spec := &ast.ImportSpec{
		Path: &ast.BasicLit{Kind: token.STRING, Value: quoted},
	}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if ok && gd.Tok == token.IMPORT {
			gd.Specs = append(gd.Specs, spec)
			if !gd.Lparen.IsValid() {
				gd.Lparen = gd.Pos()
			}
			file.Imports = append(file.Imports, spec)
			return
		}
	}
	importDecl := &ast.GenDecl{
		Tok:   token.IMPORT,
		Specs: []ast.Spec{spec},
	}
	file.Decls = append([]ast.Decl{importDecl}, file.Decls...)
	file.Imports = append(file.Imports, spec)
}
