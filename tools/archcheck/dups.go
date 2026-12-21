package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	dupBaselineRelPath = "tools/archcheck/testdata/dup-baseline.txt"
	minDupBodyLines    = 5
	dupHashHexLen      = 16
)

var (
	dupOKDirectiveRe = regexp.MustCompile(`^(?://|/\*)\s*dup-ok(?:\s|:|\*/|$)`)
	dupHashRe        = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

type funcBodyEntry struct {
	rel    string
	dirRel string
	line   int
	name   string
	isTest bool
	hash   string
}

type dupBaselineKey struct {
	rel  string
	name string
	hash string
}

type dupBaselineEntry struct {
	key    dupBaselineKey
	lineNo int
}

type dupCandidate struct {
	owner any
	line  int
	name  string
	ft    *ast.FuncType
	body  *ast.BlockStmt
}

func checkDuplicateBodies(absRoot string, fset *token.FileSet, files []parsedFile, baselinePath string) ([]string, error) {
	resolvedPath, displayPath, err := resolveBaselinePath(absRoot, baselinePath)
	if err != nil {
		return nil, err
	}
	baselineEntries, err := loadDupBaseline(resolvedPath, displayPath)
	if err != nil {
		return nil, err
	}

	var violations []string
	var funcs []funcBodyEntry

	for _, pf := range files {
		fileViolations, fileFuncs, err := collectDuplicateCandidates(fset, pf)
		if err != nil {
			return nil, err
		}
		violations = append(violations, fileViolations...)
		funcs = append(funcs, fileFuncs...)
	}

	sort.Slice(funcs, func(i, j int) bool {
		if funcs[i].rel != funcs[j].rel {
			return funcs[i].rel < funcs[j].rel
		}
		if funcs[i].line != funcs[j].line {
			return funcs[i].line < funcs[j].line
		}
		return funcs[i].name < funcs[j].name
	})

	groups := make(map[string][]funcBodyEntry)
	for _, fn := range funcs {
		groups[fn.hash] = append(groups[fn.hash], fn)
	}

	baselineByKey := make(map[dupBaselineKey]dupBaselineEntry, len(baselineEntries))
	for _, entry := range baselineEntries {
		baselineByKey[entry.key] = entry
	}
	matchedBaseline := make(map[dupBaselineKey]bool, len(baselineEntries))

	hashes := make([]string, 0, len(groups))
	for h, group := range groups {
		if len(group) > 1 {
			hashes = append(hashes, h)
		}
	}
	sort.Strings(hashes)

	for _, h := range hashes {
		group := groups[h]
		first := group[0]
		for _, dup := range group[1:] {
			key := dupBaselineKey{rel: dup.rel, name: dup.name, hash: dup.hash}
			if _, ok := baselineByKey[key]; ok && !matchedBaseline[key] {
				matchedBaseline[key] = true
				continue
			}
			violations = append(violations, fmt.Sprintf(
				"%s:%d: duplicate function body %s (matches %s:%d %s); %s",
				dup.rel, dup.line, dup.name, first.rel, first.line, first.name, remediationAdvice(first, dup),
			))
		}
	}

	for _, entry := range baselineEntries {
		if !matchedBaseline[entry.key] {
			violations = append(violations, fmt.Sprintf(
				"%s:%d: stale duplicate-body baseline entry %s %s (%s) no longer matches a duplicate; delete it from the baseline",
				displayPath, entry.lineNo, entry.key.rel, entry.key.name, entry.key.hash,
			))
		}
	}

	sort.Strings(violations)
	return violations, nil
}

func remediationAdvice(first, dup funcBodyEntry) string {
	if dup.dirRel == first.dirRel {
		return fmt.Sprintf("reuse %s in %s or mark deliberate copies with // dup-ok: <reason>", first.name, first.dirRel)
	}
	if dup.isTest && first.isTest {
		return "reuse an existing production-referenced exported helper from an allowed package, or mark this deliberate test copy with // dup-ok: <reason> (archcheck forbids unlisted packages and test-only internal exports)"
	}
	return "move or reuse the helper as an exported function in an allowed shared package (see allowedInternalImports) with production callers, or mark deliberate copies with // dup-ok: <reason>"
}

func resolveBaselinePath(absRoot, baselinePath string) (string, string, error) {
	trimmed := strings.TrimSpace(baselinePath)
	if trimmed == "" {
		return "", "", errors.New("duplicate-body baseline path must not be empty")
	}
	if filepath.IsAbs(trimmed) {
		cleaned := filepath.Clean(trimmed)
		return cleaned, filepath.ToSlash(cleaned), nil
	}
	relClean := filepath.Clean(trimmed)
	return filepath.Join(absRoot, relClean), filepath.ToSlash(relClean), nil
}

func loadDupBaseline(resolvedPath, displayPath string) ([]dupBaselineEntry, error) {
	raw, err := readBaselineFile(resolvedPath)
	if err != nil {
		return nil, fmt.Errorf("read duplicate-body baseline %s: %w", displayPath, err)
	}

	var entries []dupBaselineEntry
	seen := make(map[dupBaselineKey]int)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("parse duplicate-body baseline %s:%d: expected 3 fields (<path> <func> <hash>), got %d", displayPath, lineNo, len(fields))
		}
		relPath, fnName, hash := fields[0], fields[1], fields[2]
		if !isValidBaselineRelPath(relPath) {
			return nil, fmt.Errorf("parse duplicate-body baseline %s:%d: invalid relative Go path %q", displayPath, lineNo, relPath)
		}
		if !token.IsIdentifier(fnName) {
			return nil, fmt.Errorf("parse duplicate-body baseline %s:%d: invalid Go function identifier %q", displayPath, lineNo, fnName)
		}
		if !dupHashRe.MatchString(hash) {
			return nil, fmt.Errorf("parse duplicate-body baseline %s:%d: invalid %d-char hex hash %q", displayPath, lineNo, dupHashHexLen, hash)
		}
		key := dupBaselineKey{rel: relPath, name: fnName, hash: hash}
		if prevLine, dup := seen[key]; dup {
			return nil, fmt.Errorf("parse duplicate-body baseline %s:%d: duplicate entry already listed on line %d", displayPath, lineNo, prevLine)
		}
		seen[key] = lineNo
		entries = append(entries, dupBaselineEntry{key: key, lineNo: lineNo})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan duplicate-body baseline %s: %w", displayPath, err)
	}
	return entries, nil
}

func readBaselineFile(fullPath string) ([]byte, error) {
	dir := filepath.Dir(fullPath)
	base := filepath.Base(fullPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(base)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", fullPath)
	}
	return root.ReadFile(base)
}

func isValidBaselineRelPath(rel string) bool {
	if rel == "" || strings.ContainsRune(rel, '\\') || path.IsAbs(rel) {
		return false
	}
	if path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || rel == ".." {
		return false
	}
	return strings.HasSuffix(rel, ".go")
}

func collectDuplicateCandidates(fset *token.FileSet, pf parsedFile) ([]string, []funcBodyEntry, error) {
	docOwner := make(map[*ast.Comment]any)
	var candidates []dupCandidate

	for _, decl := range pf.file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil || d.Body == nil {
				continue
			}
			if d.Doc != nil {
				for _, c := range d.Doc.List {
					docOwner[c] = d
				}
			}
			candidates = append(candidates, dupCandidate{
				owner: d,
				line:  fset.PositionFor(d.Pos(), false).Line,
				name:  d.Name.Name,
				ft:    d.Type,
				body:  d.Body,
			})
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				hasFuncLit := false
				for i, val := range vs.Values {
					lit, ok := val.(*ast.FuncLit)
					if !ok || lit.Body == nil {
						continue
					}
					hasFuncLit = true
					name := "_"
					pos := lit.Pos()
					if i < len(vs.Names) {
						name = vs.Names[i].Name
						pos = vs.Names[i].Pos()
					}
					candidates = append(candidates, dupCandidate{
						owner: vs,
						line:  fset.PositionFor(pos, false).Line,
						name:  name,
						ft:    lit.Type,
						body:  lit.Body,
					})
				}
				if !hasFuncLit {
					continue
				}
				if vs.Doc != nil {
					for _, c := range vs.Doc.List {
						docOwner[c] = vs
					}
				}
				if d.Doc != nil && (!d.Lparen.IsValid() || len(d.Specs) == 1) {
					for _, c := range d.Doc.List {
						docOwner[c] = vs
					}
				}
			}
		}
	}

	var violations []string
	exemptOwners := make(map[any]bool)
	invalidDupOK := make(map[any]bool)
	for _, cg := range pf.file.Comments {
		for _, c := range cg.List {
			if !dupOKDirectiveRe.MatchString(c.Text) {
				continue
			}
			line := fset.PositionFor(c.Pos(), false).Line
			owner, attached := docOwner[c]
			if !attached {
				violations = append(violations, fmt.Sprintf("%s:%d: // dup-ok must be placed directly above a plain function or package-level func var declaration", pf.rel, line))
				continue
			}
			if !hasDupOKReason(c.Text) {
				invalidDupOK[owner] = true
				violations = append(violations, fmt.Sprintf("%s:%d: // dup-ok requires a non-empty reason (use // dup-ok: <reason>)", pf.rel, line))
				continue
			}
			exemptOwners[owner] = true
		}
	}

	var out []funcBodyEntry
	for _, cand := range candidates {
		if exemptOwners[cand.owner] && !invalidDupOK[cand.owner] {
			continue
		}
		bodyText, bodyLines, err := canonicalBody(fset, cand.ft, cand.body)
		if err != nil {
			return nil, nil, fmt.Errorf("canonicalise body %s.%s: %w", pf.rel, cand.name, err)
		}
		if bodyLines < minDupBodyLines {
			continue
		}
		sum := sha256.Sum256([]byte(bodyText))
		out = append(out, funcBodyEntry{
			rel:    pf.rel,
			dirRel: pf.dirRel,
			line:   cand.line,
			name:   cand.name,
			isTest: pf.isTest,
			hash:   hex.EncodeToString(sum[:dupHashHexLen/2]),
		})
	}
	return violations, out, nil
}

func canonicalBody(fset *token.FileSet, ft *ast.FuncType, body *ast.BlockStmt) (string, int, error) {
	cfg := printer.Config{Mode: printer.TabIndent, Tabwidth: 8}
	wrapper := &ast.FuncDecl{
		Name: ast.NewIdent("_"),
		Type: ft,
		Body: body,
	}
	var raw bytes.Buffer
	if err := cfg.Fprint(&raw, fset, wrapper); err != nil {
		return "", 0, err
	}
	// Re-parsing with mode 0 strips comments attached to nested declarations and struct fields
	// while keeping physical layout in cleanFset and leaving the caller's AST untouched.
	cleanFset := token.NewFileSet()
	cleanFile, err := parser.ParseFile(cleanFset, "", "package p\n"+raw.String(), 0)
	if err != nil {
		return "", 0, err
	}
	cleanFn, ok := cleanFile.Decls[0].(*ast.FuncDecl)
	if !ok || cleanFn.Body == nil {
		return "", 0, errors.New("unexpected AST when canonicalising function body")
	}

	var preserved bytes.Buffer
	if err := cfg.Fprint(&preserved, cleanFset, cleanFn.Body); err != nil {
		return "", 0, err
	}
	preservedLines := countNonEmptyLines(preserved.String())

	alphaNormaliseFunc(cleanFn.Type, cleanFn.Body)

	var canon bytes.Buffer
	if err := cfg.Fprint(&canon, token.NewFileSet(), cleanFn.Body); err != nil {
		return "", 0, err
	}
	canonText := strings.TrimSpace(canon.String())
	canonLines := strings.Count(canonText, "\n") + 1
	return canonText, max(preservedLines, canonLines), nil
}

func countNonEmptyLines(s string) int {
	n := 0
	for line := range strings.SplitSeq(s, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

type alphaNormaliser struct {
	scopes    []map[string]string
	localNext int
}

func alphaNormaliseFunc(ft *ast.FuncType, body *ast.BlockStmt) {
	a := &alphaNormaliser{}
	a.pushScope()
	if ft != nil {
		a.bindFieldList(ft.TypeParams, "_t")
		a.bindFieldList(ft.Params, "_p")
		a.bindFieldList(ft.Results, "_r")
	}
	for _, stmt := range body.List {
		a.walkStmt(stmt)
	}
	a.popScope()
}

func (a *alphaNormaliser) pushScope() {
	a.scopes = append(a.scopes, make(map[string]string))
}

func (a *alphaNormaliser) popScope() {
	a.scopes = a.scopes[:len(a.scopes)-1]
}

func (a *alphaNormaliser) bindFieldList(fl *ast.FieldList, prefix string) {
	if fl == nil {
		return
	}
	idx := 0
	for _, field := range fl.List {
		if len(field.Names) == 0 {
			idx++
			continue
		}
		for _, id := range field.Names {
			if id.Name != "_" {
				canon := fmt.Sprintf("%s%d", prefix, idx)
				a.scopes[len(a.scopes)-1][id.Name] = canon
				id.Name = canon
			}
			idx++
		}
	}
}

func (a *alphaNormaliser) bindLocalFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		a.walkExpr(field.Type, nil)
		for _, id := range field.Names {
			a.bindLocal(id)
		}
	}
}

func (a *alphaNormaliser) bindLocal(id *ast.Ident) {
	if id == nil || id.Name == "" || id.Name == "_" {
		return
	}
	cur := a.scopes[len(a.scopes)-1]
	if existing, ok := cur[id.Name]; ok {
		id.Name = existing
		return
	}
	canon := fmt.Sprintf("_v%d", a.localNext)
	a.localNext++
	cur[id.Name] = canon
	id.Name = canon
}

func (a *alphaNormaliser) rewriteIdent(id *ast.Ident) {
	if id == nil || id.Name == "_" {
		return
	}
	for i := len(a.scopes) - 1; i >= 0; i-- {
		if canon, ok := a.scopes[i][id.Name]; ok {
			id.Name = canon
			return
		}
	}
}

func (a *alphaNormaliser) walkStmt(stmt ast.Stmt) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		a.pushScope()
		for _, inner := range s.List {
			a.walkStmt(inner)
		}
		a.popScope()
	case *ast.AssignStmt:
		for _, rhs := range s.Rhs {
			a.walkExpr(rhs, nil)
		}
		for _, lhs := range s.Lhs {
			if s.Tok == token.DEFINE {
				if id, ok := lhs.(*ast.Ident); ok {
					a.bindLocal(id)
					continue
				}
			}
			a.walkExpr(lhs, nil)
		}
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, spec := range gd.Specs {
			switch sp := spec.(type) {
			case *ast.ValueSpec:
				a.walkExpr(sp.Type, nil)
				for _, val := range sp.Values {
					a.walkExpr(val, sp.Type)
				}
				for _, id := range sp.Names {
					a.bindLocal(id)
				}
			case *ast.TypeSpec:
				a.bindLocal(sp.Name)
				if sp.TypeParams != nil {
					a.pushScope()
					a.bindLocalFieldList(sp.TypeParams)
					a.walkExpr(sp.Type, nil)
					a.popScope()
				} else {
					a.walkExpr(sp.Type, nil)
				}
			}
		}
	case *ast.IfStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkExpr(s.Cond, nil)
		a.walkStmt(s.Body)
		a.walkStmt(s.Else)
		a.popScope()
	case *ast.ForStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkExpr(s.Cond, nil)
		a.walkStmt(s.Post)
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.RangeStmt:
		a.pushScope()
		a.walkExpr(s.X, nil)
		if s.Tok == token.DEFINE {
			if id, ok := s.Key.(*ast.Ident); ok {
				a.bindLocal(id)
			} else {
				a.walkExpr(s.Key, nil)
			}
			if id, ok := s.Value.(*ast.Ident); ok {
				a.bindLocal(id)
			} else {
				a.walkExpr(s.Value, nil)
			}
		} else {
			a.walkExpr(s.Key, nil)
			a.walkExpr(s.Value, nil)
		}
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.SwitchStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkExpr(s.Tag, nil)
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.TypeSwitchStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkStmt(s.Assign)
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.CaseClause:
		a.pushScope()
		for _, expr := range s.List {
			a.walkExpr(expr, nil)
		}
		for _, inner := range s.Body {
			a.walkStmt(inner)
		}
		a.popScope()
	case *ast.SelectStmt:
		a.walkStmt(s.Body)
	case *ast.CommClause:
		a.pushScope()
		a.walkStmt(s.Comm)
		for _, inner := range s.Body {
			a.walkStmt(inner)
		}
		a.popScope()
	case *ast.LabeledStmt:
		a.walkStmt(s.Stmt)
	case *ast.ExprStmt:
		a.walkExpr(s.X, nil)
	case *ast.ReturnStmt:
		for _, res := range s.Results {
			a.walkExpr(res, nil)
		}
	case *ast.DeferStmt:
		a.walkExpr(s.Call, nil)
	case *ast.GoStmt:
		a.walkExpr(s.Call, nil)
	case *ast.SendStmt:
		a.walkExpr(s.Chan, nil)
		a.walkExpr(s.Value, nil)
	case *ast.IncDecStmt:
		a.walkExpr(s.X, nil)
	}
}

func (a *alphaNormaliser) walkExpr(expr ast.Expr, expectedType ast.Expr) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.Ident:
		a.rewriteIdent(e)
	case *ast.SelectorExpr:
		a.walkExpr(e.X, nil)
	case *ast.CompositeLit:
		a.walkExpr(e.Type, nil)
		litType := e.Type
		if litType == nil {
			litType = expectedType
		}
		for {
			star, ok := litType.(*ast.StarExpr)
			if !ok {
				break
			}
			litType = star.X
		}
		switch container := litType.(type) {
		case *ast.MapType:
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					a.walkExpr(kv.Key, container.Key)
					a.walkExpr(kv.Value, container.Value)
				} else {
					a.walkExpr(elt, container.Value)
				}
			}
		case *ast.ArrayType:
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					a.walkExpr(kv.Key, nil)
					a.walkExpr(kv.Value, container.Elt)
				} else {
					a.walkExpr(elt, container.Elt)
				}
			}
		default:
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if _, isFieldKey := kv.Key.(*ast.Ident); !isFieldKey {
						a.walkExpr(kv.Key, nil)
					}
					a.walkExpr(kv.Value, nil)
				} else {
					a.walkExpr(elt, nil)
				}
			}
		}
	case *ast.KeyValueExpr:
		if _, isFieldKey := e.Key.(*ast.Ident); !isFieldKey {
			a.walkExpr(e.Key, nil)
		}
		a.walkExpr(e.Value, nil)
	case *ast.FuncLit:
		a.pushScope()
		if e.Type != nil {
			a.bindLocalFieldList(e.Type.Params)
			a.bindLocalFieldList(e.Type.Results)
		}
		if e.Body != nil {
			for _, inner := range e.Body.List {
				a.walkStmt(inner)
			}
		}
		a.popScope()
	case *ast.CallExpr:
		a.walkExpr(e.Fun, nil)
		for _, arg := range e.Args {
			a.walkExpr(arg, nil)
		}
	case *ast.UnaryExpr:
		a.walkExpr(e.X, expectedType)
	case *ast.BinaryExpr:
		a.walkExpr(e.X, nil)
		a.walkExpr(e.Y, nil)
	case *ast.ParenExpr:
		a.walkExpr(e.X, expectedType)
	case *ast.StarExpr:
		a.walkExpr(e.X, nil)
	case *ast.IndexExpr:
		a.walkExpr(e.X, nil)
		a.walkExpr(e.Index, nil)
	case *ast.IndexListExpr:
		a.walkExpr(e.X, nil)
		for _, idx := range e.Indices {
			a.walkExpr(idx, nil)
		}
	case *ast.SliceExpr:
		a.walkExpr(e.X, nil)
		a.walkExpr(e.Low, nil)
		a.walkExpr(e.High, nil)
		a.walkExpr(e.Max, nil)
	case *ast.TypeAssertExpr:
		a.walkExpr(e.X, nil)
		a.walkExpr(e.Type, nil)
	case *ast.Ellipsis:
		a.walkExpr(e.Elt, nil)
	case *ast.ArrayType:
		a.walkExpr(e.Len, nil)
		a.walkExpr(e.Elt, nil)
	case *ast.MapType:
		a.walkExpr(e.Key, nil)
		a.walkExpr(e.Value, nil)
	case *ast.ChanType:
		a.walkExpr(e.Value, nil)
	case *ast.StructType:
		if e.Fields != nil {
			for _, f := range e.Fields.List {
				a.walkExpr(f.Type, nil)
			}
		}
	case *ast.InterfaceType:
		if e.Methods != nil {
			for _, f := range e.Methods.List {
				a.walkExpr(f.Type, nil)
			}
		}
	case *ast.FuncType:
		if e.Params != nil {
			for _, f := range e.Params.List {
				a.walkExpr(f.Type, nil)
			}
		}
		if e.Results != nil {
			for _, f := range e.Results.List {
				a.walkExpr(f.Type, nil)
			}
		}
	}
}

func hasDupOKReason(commentText string) bool {
	trimmed := strings.TrimSpace(commentText)
	if !strings.HasPrefix(trimmed, "//") {
		return false
	}
	rest, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(trimmed, "//")), "dup-ok")
	if !ok || !strings.HasPrefix(rest, ":") {
		return false
	}
	reason := strings.TrimSpace(rest[1:])
	for _, r := range reason {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
	}
	return false
}
