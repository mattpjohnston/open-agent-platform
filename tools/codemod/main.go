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
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const securityImportSuffix = "/internal/security"

var versionSuffixRe = regexp.MustCompile(`^v[0-9]+$`)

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
			Name:        "test-math-rand-v2",
			Description: "Upgrade *_test.go `math/rand` imports and v1 selector calls to `math/rand/v2`",
			Apply:       applyTestMathRandV2Rule,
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

func applyTestMathRandV2Rule(_ *token.FileSet, file *ast.File, relPath string) bool {
	if !strings.HasSuffix(relPath, "_test.go") {
		return false
	}
	randAlias := ""
	changed := false
	for _, imp := range file.Imports {
		if imp.Path == nil {
			continue
		}
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if p == "math/rand" {
			imp.Path.Value = `"math/rand/v2"`
			changed = true
			if imp.Name != nil {
				if imp.Name.Name != "_" && imp.Name.Name != "." {
					randAlias = imp.Name.Name
				}
			} else {
				randAlias = "rand"
			}
		}
	}
	if !changed || randAlias == "" {
		return changed
	}

	v1ToV2Methods := map[string]string{
		"Intn":   "IntN",
		"Int63n": "Int64N",
		"Int31n": "Int32N",
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgId, ok := sel.X.(*ast.Ident)
		if !ok || pkgId.Name != randAlias {
			return true
		}
		if nextName, mapped := v1ToV2Methods[sel.Sel.Name]; mapped {
			sel.Sel.Name = nextName
		}
		return true
	})
	return true
}

type errorsIsCtx struct {
	secAlias     string
	inSecPkg     bool
	errAlias     string
	needErrAlias string
	needError    bool
}

func resolveImportLocalName(imp *ast.ImportSpec, impPath string) string {
	if imp.Name != nil {
		return imp.Name.Name
	}
	base := path.Base(impPath)
	if versionSuffixRe.MatchString(base) {
		base = path.Base(path.Dir(impPath))
	} else if idx := strings.IndexByte(base, '.'); idx > 0 && versionSuffixRe.MatchString(base[idx+1:]) {
		base = base[:idx]
	}
	return strings.ReplaceAll(base, "-", "_")
}

func applyErrorsIsRule(_ *token.FileSet, file *ast.File, _ string) bool {
	ctx := &errorsIsCtx{
		inSecPkg: file.Name != nil && file.Name.Name == "security",
		errAlias: "errors",
	}
	hasNamedErrorsImport := false
	hasBlankOrDotErrors := false
	usedIdents := make(map[string]bool)
	for _, imp := range file.Imports {
		if imp.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		localName := resolveImportLocalName(imp, impPath)
		if localName != "_" && localName != "." {
			usedIdents[localName] = true
		}
		if impPath == "errors" {
			switch {
			case imp.Name == nil:
				ctx.errAlias = "errors"
				hasNamedErrorsImport = true
			case imp.Name.Name == "_" || imp.Name.Name == ".":
				hasBlankOrDotErrors = true
			default:
				ctx.errAlias = imp.Name.Name
				hasNamedErrorsImport = true
			}
		}
		if impPath == "internal/security" || strings.HasSuffix(impPath, securityImportSuffix) {
			if localName != "_" && localName != "." {
				ctx.secAlias = localName
			}
		}
	}
	if ctx.secAlias == "" && !ctx.inSecPkg {
		return false
	}
	if !hasNamedErrorsImport && (hasBlankOrDotErrors || usedIdents["errors"]) {
		alias := "stderrors"
		for usedIdents[alias] {
			alias += "1"
		}
		ctx.errAlias = alias
		ctx.needErrAlias = alias
	}

	changed := false
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil && ctx.rewriteBlock(d.Body) {
				changed = true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i := range vs.Values {
					if ctx.rewriteExprSlot(&vs.Values[i]) {
						changed = true
					}
				}
			}
		}
	}
	if changed && ctx.needError && !hasNamedErrorsImport {
		ensureImportWithAlias(file, ctx.needErrAlias, "errors")
	}
	return changed
}

func (c *errorsIsCtx) rewriteBlock(blk *ast.BlockStmt) bool {
	if blk == nil {
		return false
	}
	changed := false
	for _, stmt := range blk.List {
		if c.rewriteStmt(stmt) {
			changed = true
		}
	}
	return changed
}

func (c *errorsIsCtx) rewriteStmt(stmt ast.Stmt) bool {
	if stmt == nil {
		return false
	}
	changed := false
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		return c.rewriteBlock(s)
	case *ast.LabeledStmt:
		return c.rewriteStmt(s.Stmt)
	case *ast.IfStmt:
		if c.rewriteStmt(s.Init) {
			changed = true
		}
		if c.rewriteExprSlot(&s.Cond) {
			changed = true
		}
		if c.rewriteBlock(s.Body) {
			changed = true
		}
		if c.rewriteStmt(s.Else) {
			changed = true
		}
	case *ast.ForStmt:
		if c.rewriteStmt(s.Init) {
			changed = true
		}
		if c.rewriteExprSlot(&s.Cond) {
			changed = true
		}
		if c.rewriteStmt(s.Post) {
			changed = true
		}
		if c.rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.RangeStmt:
		if c.rewriteExprSlot(&s.X) {
			changed = true
		}
		if c.rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.SwitchStmt:
		if c.rewriteStmt(s.Init) {
			changed = true
		}
		if c.rewriteExprSlot(&s.Tag) {
			changed = true
		}
		if c.rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.TypeSwitchStmt:
		if c.rewriteStmt(s.Init) {
			changed = true
		}
		if c.rewriteStmt(s.Assign) {
			changed = true
		}
		if c.rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.SelectStmt:
		if c.rewriteBlock(s.Body) {
			changed = true
		}
	case *ast.CaseClause:
		for i := range s.List {
			if c.rewriteExprSlot(&s.List[i]) {
				changed = true
			}
		}
		for _, sub := range s.Body {
			if c.rewriteStmt(sub) {
				changed = true
			}
		}
	case *ast.CommClause:
		if c.rewriteStmt(s.Comm) {
			changed = true
		}
		for _, sub := range s.Body {
			if c.rewriteStmt(sub) {
				changed = true
			}
		}
	case *ast.AssignStmt:
		for i := range s.Lhs {
			if c.rewriteExprSlot(&s.Lhs[i]) {
				changed = true
			}
		}
		for i := range s.Rhs {
			if c.rewriteExprSlot(&s.Rhs[i]) {
				changed = true
			}
		}
	case *ast.SendStmt:
		if c.rewriteExprSlot(&s.Chan) {
			changed = true
		}
		if c.rewriteExprSlot(&s.Value) {
			changed = true
		}
	case *ast.ReturnStmt:
		for i := range s.Results {
			if c.rewriteExprSlot(&s.Results[i]) {
				changed = true
			}
		}
	case *ast.ExprStmt:
		if c.rewriteExprSlot(&s.X) {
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
				if c.rewriteExprSlot(&vs.Values[i]) {
					changed = true
				}
			}
		}
	case *ast.DeferStmt:
		if s.Call != nil {
			var e ast.Expr = s.Call
			if c.rewriteExprSlot(&e) {
				changed = true
			}
		}
	case *ast.GoStmt:
		if s.Call != nil {
			var e ast.Expr = s.Call
			if c.rewriteExprSlot(&e) {
				changed = true
			}
		}
	}
	return changed
}

func (c *errorsIsCtx) rewriteExprSlot(slot *ast.Expr) bool {
	if slot == nil || *slot == nil {
		return false
	}
	changed := false
	switch e := (*slot).(type) {
	case *ast.ParenExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.UnaryExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.StarExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.CallExpr:
		if c.rewriteExprSlot(&e.Fun) {
			changed = true
		}
		for i := range e.Args {
			if c.rewriteExprSlot(&e.Args[i]) {
				changed = true
			}
		}
	case *ast.FuncLit:
		if c.rewriteBlock(e.Body) {
			changed = true
		}
	case *ast.CompositeLit:
		for i := range e.Elts {
			if c.rewriteExprSlot(&e.Elts[i]) {
				changed = true
			}
		}
	case *ast.KeyValueExpr:
		if c.rewriteExprSlot(&e.Key) {
			changed = true
		}
		if c.rewriteExprSlot(&e.Value) {
			changed = true
		}
	case *ast.IndexExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
		if c.rewriteExprSlot(&e.Index) {
			changed = true
		}
	case *ast.IndexListExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
		for i := range e.Indices {
			if c.rewriteExprSlot(&e.Indices[i]) {
				changed = true
			}
		}
	case *ast.SliceExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
		if c.rewriteExprSlot(&e.Low) {
			changed = true
		}
		if c.rewriteExprSlot(&e.High) {
			changed = true
		}
		if c.rewriteExprSlot(&e.Max) {
			changed = true
		}
	case *ast.TypeAssertExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.SelectorExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
	case *ast.BinaryExpr:
		if c.rewriteExprSlot(&e.X) {
			changed = true
		}
		if c.rewriteExprSlot(&e.Y) {
			changed = true
		}
		if replacement, ok := c.convertSecuritySentinelCompare(e); ok {
			*slot = replacement
			c.needError = true
			return true
		}
	}
	return changed
}

func (c *errorsIsCtx) convertSecuritySentinelCompare(bin *ast.BinaryExpr) (ast.Expr, bool) {
	if bin.Op != token.EQL && bin.Op != token.NEQ {
		return nil, false
	}
	var errArg, target ast.Expr
	switch {
	case c.isSecurityErrSentinel(bin.Y) && !isNilIdent(bin.X):
		errArg = bin.X
		target = bin.Y
	case c.isSecurityErrSentinel(bin.X) && !isNilIdent(bin.Y):
		errArg = bin.Y
		target = bin.X
	default:
		return nil, false
	}
	call := &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X:   ast.NewIdent(c.errAlias),
			Sel: ast.NewIdent("Is"),
		},
		Args: []ast.Expr{errArg, target},
	}
	if bin.Op == token.NEQ {
		return &ast.UnaryExpr{Op: token.NOT, X: call}, true
	}
	return call, true
}

func (c *errorsIsCtx) isSecurityErrSentinel(expr ast.Expr) bool {
	if c.inSecPkg {
		if id, ok := expr.(*ast.Ident); ok && strings.HasPrefix(id.Name, "Err") {
			return true
		}
	}
	if c.secAlias == "" {
		return false
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == c.secAlias && strings.HasPrefix(sel.Sel.Name, "Err")
}

func isNilIdent(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "nil"
}

func ensureImportWithAlias(file *ast.File, alias, pkgPath string) {
	quoted := `"` + pkgPath + `"`
	for _, imp := range file.Imports {
		if imp.Path != nil && imp.Path.Value == quoted {
			if alias == "" {
				if imp.Name == nil {
					return
				}
			} else if imp.Name != nil && imp.Name.Name == alias {
				return
			}
		}
	}
	spec := &ast.ImportSpec{
		Path: &ast.BasicLit{Kind: token.STRING, Value: quoted},
	}
	if alias != "" {
		spec.Name = ast.NewIdent(alias)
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
