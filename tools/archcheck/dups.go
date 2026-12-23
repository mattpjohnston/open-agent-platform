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
	"strconv"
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
	rel     string
	dirRel  string
	pkgName string
	line    int
	name    string
	isTest  bool
	hash    string
}

type pkgTypeKey struct {
	dirRel  string
	pkgName string
}

type dupTypeDef struct {
	expr       ast.Expr
	typeParams []string
	pkgKey     pkgTypeKey
	imports    map[string]string
}

func extractTypeParamNames(fl *ast.FieldList) []string {
	if fl == nil || len(fl.List) == 0 {
		return nil
	}
	var names []string
	for _, field := range fl.List {
		for _, id := range field.Names {
			if id != nil && id.Name != "" {
				names = append(names, id.Name)
			}
		}
	}
	return names
}

type dupTypeCatalog struct {
	modPath       string
	byPkg         map[pkgTypeKey]map[string]dupTypeDef
	prodPkgByDir  map[string]string
	importsByFile map[string]map[string]string
}

func buildDupTypeCatalog(modPath string, files []parsedFile) *dupTypeCatalog {
	cat := &dupTypeCatalog{
		modPath:       modPath,
		byPkg:         make(map[pkgTypeKey]map[string]dupTypeDef),
		prodPkgByDir:  make(map[string]string),
		importsByFile: make(map[string]map[string]string, len(files)),
	}
	for _, pf := range files {
		imports := make(map[string]string, len(pf.file.Imports))
		for _, imp := range pf.file.Imports {
			if imp.Path == nil {
				continue
			}
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			localName := resolveImportLocalName(imp, impPath)
			if localName != "_" && localName != "." {
				imports[localName] = impPath
			}
		}
		cat.importsByFile[pf.rel] = imports
		key := pkgTypeKey{dirRel: pf.dirRel, pkgName: pf.pkgName}
		if !pf.isTest {
			cat.prodPkgByDir[pf.dirRel] = pf.pkgName
		}
		if cat.byPkg[key] == nil {
			cat.byPkg[key] = make(map[string]dupTypeDef)
		}
		for _, decl := range pf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name == nil || ts.Name.Name == "_" {
					continue
				}
				cat.byPkg[key][ts.Name.Name] = dupTypeDef{
					expr:       ts.Type,
					typeParams: extractTypeParamNames(ts.TypeParams),
					pkgKey:     key,
					imports:    imports,
				}
			}
		}
	}
	return cat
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

func checkDuplicateBodies(absRoot, modPath string, fset *token.FileSet, files []parsedFile, baselinePath string) ([]string, error) {
	resolvedPath, displayPath, err := resolveBaselinePath(absRoot, baselinePath)
	if err != nil {
		return nil, err
	}
	baselineEntries, err := loadDupBaseline(resolvedPath, displayPath)
	if err != nil {
		return nil, err
	}

	catalog := buildDupTypeCatalog(modPath, files)
	var violations []string
	var funcs []funcBodyEntry

	for _, pf := range files {
		fileViolations, fileFuncs, err := collectDuplicateCandidates(fset, pf, catalog)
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
	if dup.dirRel == first.dirRel && dup.pkgName == first.pkgName {
		if first.isTest && !dup.isTest {
			return fmt.Sprintf("move %s out of *_test.go into a non-test file in %s so production and test code can reuse it, or mark deliberate copies with // dup-ok: <reason>", first.name, first.dirRel)
		}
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

func collectDuplicateCandidates(fset *token.FileSet, pf parsedFile, catalog *dupTypeCatalog) ([]string, []funcBodyEntry, error) {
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
					lit, ok := ast.Unparen(val).(*ast.FuncLit)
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

	pkgKey := pkgTypeKey{dirRel: pf.dirRel, pkgName: pf.pkgName}
	fileImports := catalog.importsByFile[pf.rel]
	var out []funcBodyEntry
	for _, cand := range candidates {
		if exemptOwners[cand.owner] && !invalidDupOK[cand.owner] {
			continue
		}
		bodyText, bodyLines, err := canonicalBody(fset, cand.ft, cand.body, catalog, pkgKey, fileImports)
		if err != nil {
			return nil, nil, fmt.Errorf("canonicalise body %s.%s: %w", pf.rel, cand.name, err)
		}
		if bodyLines < minDupBodyLines {
			continue
		}
		sum := sha256.Sum256([]byte(bodyText))
		out = append(out, funcBodyEntry{
			rel:     pf.rel,
			dirRel:  pf.dirRel,
			pkgName: pf.pkgName,
			line:    cand.line,
			name:    cand.name,
			isTest:  pf.isTest,
			hash:    hex.EncodeToString(sum[:dupHashHexLen/2]),
		})
	}
	return violations, out, nil
}

func canonicalBody(fset *token.FileSet, ft *ast.FuncType, body *ast.BlockStmt, catalog *dupTypeCatalog, pkgKey pkgTypeKey, fileImports map[string]string) (string, int, error) {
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

	alphaNormaliseFunc(cleanFn.Type, cleanFn.Body, catalog, pkgKey, fileImports)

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

type localTypeDef struct {
	expr       ast.Expr
	typeParams []string
}

type typeCtx struct {
	expr     ast.Expr
	pkgKey   pkgTypeKey
	imports  map[string]string
	isLocal  bool
	typeArgs map[string]typeCtx
	union    []typeCtx
}

type labelScope struct {
	names map[string]string
	next  int
}

type alphaNormaliser struct {
	scopes      []map[string]string
	localTypes  []map[string]localTypeDef
	labelScopes []labelScope
	localNext   int
	catalog     *dupTypeCatalog
	pkgKey      pkgTypeKey
	fileImports map[string]string
}

func alphaNormaliseFunc(ft *ast.FuncType, body *ast.BlockStmt, catalog *dupTypeCatalog, pkgKey pkgTypeKey, fileImports map[string]string) {
	a := &alphaNormaliser{
		catalog:     catalog,
		pkgKey:      pkgKey,
		fileImports: fileImports,
	}
	a.pushScope()
	a.pushLabelScope()
	if ft != nil {
		a.bindFieldList(ft.TypeParams, "_t")
		a.walkFieldListTypes(ft.TypeParams)
		a.recordTypeParamConstraints(ft.TypeParams)
		a.bindFieldList(ft.Params, "_p")
		a.bindFieldList(ft.Results, "_r")
	}
	for _, stmt := range body.List {
		a.walkStmt(stmt)
	}
	a.popLabelScope()
	a.popScope()
}

func (a *alphaNormaliser) pushLabelScope() {
	a.labelScopes = append(a.labelScopes, labelScope{names: make(map[string]string)})
}

func (a *alphaNormaliser) popLabelScope() {
	a.labelScopes = a.labelScopes[:len(a.labelScopes)-1]
}

func (a *alphaNormaliser) rewriteLabel(id *ast.Ident) {
	if id == nil || id.Name == "" || id.Name == "_" || len(a.labelScopes) == 0 {
		return
	}
	top := &a.labelScopes[len(a.labelScopes)-1]
	if canon, ok := top.names[id.Name]; ok {
		id.Name = canon
		return
	}
	canon := fmt.Sprintf("_l%d", top.next)
	top.next++
	top.names[id.Name] = canon
	id.Name = canon
}

func (a *alphaNormaliser) pushScope() {
	a.scopes = append(a.scopes, make(map[string]string))
	a.localTypes = append(a.localTypes, make(map[string]localTypeDef))
}

func (a *alphaNormaliser) popScope() {
	a.scopes = a.scopes[:len(a.scopes)-1]
	a.localTypes = a.localTypes[:len(a.localTypes)-1]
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

func (a *alphaNormaliser) recordTypeParamConstraints(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		if field.Type == nil {
			continue
		}
		for _, id := range field.Names {
			if id != nil && id.Name != "" && id.Name != "_" {
				a.localTypes[len(a.localTypes)-1][id.Name] = localTypeDef{expr: field.Type}
			}
		}
	}
}

func (a *alphaNormaliser) walkFieldListTypes(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		a.walkExpr(field.Type, typeCtx{})
	}
}

func (a *alphaNormaliser) bindLocalFieldNames(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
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

func (a *alphaNormaliser) localTypeCtx(expr ast.Expr) typeCtx {
	if expr == nil {
		return typeCtx{}
	}
	return typeCtx{
		expr:    expr,
		pkgKey:  a.pkgKey,
		imports: a.fileImports,
		isLocal: true,
	}
}

func (a *alphaNormaliser) lookupLocalType(name string) (localTypeDef, bool) {
	for i := len(a.localTypes) - 1; i >= 0; i-- {
		if def, ok := a.localTypes[i][name]; ok {
			return def, true
		}
	}
	return localTypeDef{}, false
}

var stdlibMapTypes = map[string]map[string]bool{
	"go/ast":         {"CommentMap": true},
	"html/template":  {"FuncMap": true},
	"net/http":       {"Header": true},
	"net/mail":       {"Header": true},
	"net/textproto":  {"MIMEHeader": true},
	"net/url":        {"Values": true},
	"testing/fstest": {"MapFS": true},
	"text/template":  {"FuncMap": true},
}

func isStdlibMapType(impPath, name string) bool {
	return stdlibMapTypes[impPath][name]
}

func (tc typeCtx) child(expr ast.Expr) typeCtx {
	if expr == nil {
		return typeCtx{}
	}
	return typeCtx{
		expr:     expr,
		pkgKey:   tc.pkgKey,
		imports:  tc.imports,
		isLocal:  tc.isLocal,
		typeArgs: tc.typeArgs,
	}
}

func bindTypeArgs(params []string, args []typeCtx) map[string]typeCtx {
	if len(params) == 0 || len(args) == 0 {
		return nil
	}
	n := min(len(params), len(args))
	bound := make(map[string]typeCtx, n)
	for i := range n {
		if params[i] != "_" {
			bound[params[i]] = args[i]
		}
	}
	return bound
}

type containerKind uint8

const (
	containerUnknown containerKind = iota
	containerMap
	containerArray
	containerStruct
)

type resolvedContainer struct {
	kind       containerKind
	keyCtx     typeCtx
	valCtx     typeCtx
	eltCtx     typeCtx
	structType *ast.StructType
	structCtx  typeCtx
}

func makeUnionTypeCtx(terms []typeCtx) typeCtx {
	if len(terms) == 0 {
		return typeCtx{}
	}
	if len(terms) == 1 {
		return terms[0]
	}
	return typeCtx{union: terms}
}

// resolveCompositeContainer resolves a composite literal's target type lazily
// by one container level so recursive union types (e.g. type Tree map[*Tree]Tree)
// never trigger exponential recursion.
func (a *alphaNormaliser) resolveCompositeContainer(tc typeCtx) resolvedContainer {
	work := make([]typeCtx, 0, 4)
	if len(tc.union) > 0 {
		work = append(work, tc.union...)
	} else if tc.expr != nil {
		work = append(work, tc)
	}
	if len(work) == 0 {
		return resolvedContainer{}
	}

	var resolved []typeCtx
	for len(work) > 0 {
		if len(work)+len(resolved) > 32 {
			return resolvedContainer{}
		}
		cur := work[0]
		work = work[1:]
		if len(cur.union) > 0 {
			work = append(work, cur.union...)
			continue
		}
		leaf, branches, ok := a.resolveSingleTypeStep(cur)
		if !ok {
			return resolvedContainer{}
		}
		if len(branches) > 0 {
			work = append(work, branches...)
			continue
		}
		resolved = append(resolved, leaf)
	}
	if len(resolved) == 0 {
		return resolvedContainer{}
	}

	switch first := resolved[0].expr.(type) {
	case *ast.MapType:
		keys := make([]typeCtx, 0, len(resolved))
		vals := make([]typeCtx, 0, len(resolved))
		for _, r := range resolved {
			mt, ok := r.expr.(*ast.MapType)
			if !ok {
				return resolvedContainer{}
			}
			if mt.Key != nil {
				keys = append(keys, r.child(mt.Key))
			}
			if mt.Value != nil {
				vals = append(vals, r.child(mt.Value))
			}
		}
		if len(keys) != len(resolved) {
			keys = nil
		}
		if len(vals) != len(resolved) {
			vals = nil
		}
		return resolvedContainer{
			kind:   containerMap,
			keyCtx: makeUnionTypeCtx(keys),
			valCtx: makeUnionTypeCtx(vals),
		}
	case *ast.ArrayType:
		elts := make([]typeCtx, 0, len(resolved))
		for _, r := range resolved {
			at, ok := r.expr.(*ast.ArrayType)
			if !ok {
				return resolvedContainer{}
			}
			if at.Elt != nil {
				elts = append(elts, r.child(at.Elt))
			}
		}
		if len(elts) != len(resolved) {
			elts = nil
		}
		return resolvedContainer{
			kind:   containerArray,
			eltCtx: makeUnionTypeCtx(elts),
		}
	case *ast.StructType:
		if len(resolved) != 1 {
			return resolvedContainer{}
		}
		return resolvedContainer{
			kind:       containerStruct,
			structType: first,
			structCtx:  resolved[0],
		}
	default:
		return resolvedContainer{}
	}
}

func (a *alphaNormaliser) resolveSingleTypeStep(tc typeCtx) (leaf typeCtx, branches []typeCtx, ok bool) {
	cur := tc
	var pendingArgs []typeCtx
	for range 32 {
		if cur.expr == nil {
			return typeCtx{}, nil, false
		}
		switch t := cur.expr.(type) {
		case *ast.ParenExpr:
			cur.expr = t.X
		case *ast.StarExpr:
			pendingArgs = nil
			cur.expr = t.X
		case *ast.IndexExpr:
			pendingArgs = []typeCtx{cur.child(t.Index)}
			cur.expr = t.X
		case *ast.IndexListExpr:
			args := make([]typeCtx, len(t.Indices))
			for i, idx := range t.Indices {
				args[i] = cur.child(idx)
			}
			pendingArgs = args
			cur.expr = t.X
		case *ast.UnaryExpr:
			if t.Op == token.TILDE {
				pendingArgs = nil
				cur.expr = t.X
				continue
			}
			return typeCtx{}, nil, false
		case *ast.BinaryExpr:
			if t.Op != token.OR {
				return typeCtx{}, nil, false
			}
			return typeCtx{}, []typeCtx{cur.child(t.X), cur.child(t.Y)}, true
		case *ast.InterfaceType:
			pendingArgs = nil
			if t.Methods == nil || len(t.Methods.List) == 0 {
				return typeCtx{}, nil, false
			}
			var termExpr ast.Expr
			for _, m := range t.Methods.List {
				if len(m.Names) > 0 {
					continue
				}
				if termExpr != nil {
					return typeCtx{}, nil, false
				}
				termExpr = m.Type
			}
			if termExpr == nil {
				return typeCtx{}, nil, false
			}
			cur.expr = termExpr
		case *ast.MapType, *ast.ArrayType, *ast.StructType:
			return cur, nil, true
		case *ast.Ident:
			if argCtx, found := cur.typeArgs[t.Name]; found {
				pendingArgs = nil
				if len(argCtx.union) > 0 {
					return typeCtx{}, argCtx.union, true
				}
				cur = argCtx
				continue
			}
			if cur.isLocal {
				if localDef, found := a.lookupLocalType(t.Name); found {
					cur = typeCtx{
						expr:     localDef.expr,
						pkgKey:   cur.pkgKey,
						imports:  cur.imports,
						isLocal:  true,
						typeArgs: bindTypeArgs(localDef.typeParams, pendingArgs),
					}
					pendingArgs = nil
					continue
				}
			}
			if a.catalog != nil {
				if def, found := a.catalog.byPkg[cur.pkgKey][t.Name]; found {
					cur = typeCtx{
						expr:     def.expr,
						pkgKey:   def.pkgKey,
						imports:  def.imports,
						isLocal:  false,
						typeArgs: bindTypeArgs(def.typeParams, pendingArgs),
					}
					pendingArgs = nil
					continue
				}
			}
			return typeCtx{}, nil, false
		case *ast.SelectorExpr:
			pkgIdent, isIdent := t.X.(*ast.Ident)
			if !isIdent {
				return typeCtx{}, nil, false
			}
			impPath := cur.imports[pkgIdent.Name]
			if impPath == "" {
				return typeCtx{}, nil, false
			}
			if isStdlibMapType(impPath, t.Sel.Name) {
				return typeCtx{expr: &ast.MapType{}}, nil, true
			}
			if a.catalog != nil && strings.HasPrefix(impPath, a.catalog.modPath+"/") {
				targetDir := strings.TrimPrefix(impPath, a.catalog.modPath+"/")
				targetPkg := a.catalog.prodPkgByDir[targetDir]
				targetKey := pkgTypeKey{dirRel: targetDir, pkgName: targetPkg}
				if def, found := a.catalog.byPkg[targetKey][t.Sel.Name]; found {
					cur = typeCtx{
						expr:     def.expr,
						pkgKey:   def.pkgKey,
						imports:  def.imports,
						isLocal:  false,
						typeArgs: bindTypeArgs(def.typeParams, pendingArgs),
					}
					pendingArgs = nil
					continue
				}
			}
			return typeCtx{}, nil, false
		default:
			return typeCtx{}, nil, false
		}
	}
	return typeCtx{}, nil, false
}

func structFieldType(st *ast.StructType, fieldName string) ast.Expr {
	if st == nil || st.Fields == nil {
		return nil
	}
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			if embeddedName(f.Type) == fieldName {
				return f.Type
			}
			continue
		}
		for _, n := range f.Names {
			if n.Name == fieldName {
				return f.Type
			}
		}
	}
	return nil
}

func structPositionalFieldType(st *ast.StructType, idx int) ast.Expr {
	if st == nil || st.Fields == nil || idx < 0 {
		return nil
	}
	cur := 0
	for _, f := range st.Fields.List {
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		if idx < cur+count {
			return f.Type
		}
		cur += count
	}
	return nil
}

func embeddedName(expr ast.Expr) string {
	for {
		switch t := expr.(type) {
		case *ast.StarExpr:
			expr = t.X
		case *ast.ParenExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		case *ast.SelectorExpr:
			return t.Sel.Name
		default:
			return ""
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
			a.walkExpr(rhs, typeCtx{})
		}
		for _, lhs := range s.Lhs {
			if s.Tok == token.DEFINE {
				if id, ok := lhs.(*ast.Ident); ok {
					a.bindLocal(id)
					continue
				}
			}
			a.walkExpr(lhs, typeCtx{})
		}
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, spec := range gd.Specs {
			switch sp := spec.(type) {
			case *ast.ValueSpec:
				a.walkExpr(sp.Type, typeCtx{})
				valType := a.localTypeCtx(sp.Type)
				for _, val := range sp.Values {
					a.walkExpr(val, valType)
				}
				for _, id := range sp.Names {
					a.bindLocal(id)
				}
			case *ast.TypeSpec:
				a.bindLocal(sp.Name)
				if sp.TypeParams != nil {
					a.pushScope()
					a.bindLocalFieldNames(sp.TypeParams)
					a.walkFieldListTypes(sp.TypeParams)
					a.walkExpr(sp.Type, typeCtx{})
					a.popScope()
				} else {
					a.walkExpr(sp.Type, typeCtx{})
				}
				if sp.Name != nil && sp.Name.Name != "" && sp.Name.Name != "_" {
					a.localTypes[len(a.localTypes)-1][sp.Name.Name] = localTypeDef{
						expr:       sp.Type,
						typeParams: extractTypeParamNames(sp.TypeParams),
					}
				}
			}
		}
	case *ast.IfStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkExpr(s.Cond, typeCtx{})
		a.walkStmt(s.Body)
		a.walkStmt(s.Else)
		a.popScope()
	case *ast.ForStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkExpr(s.Cond, typeCtx{})
		a.walkStmt(s.Post)
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.RangeStmt:
		a.pushScope()
		a.walkExpr(s.X, typeCtx{})
		if s.Tok == token.DEFINE {
			if id, ok := s.Key.(*ast.Ident); ok {
				a.bindLocal(id)
			} else {
				a.walkExpr(s.Key, typeCtx{})
			}
			if id, ok := s.Value.(*ast.Ident); ok {
				a.bindLocal(id)
			} else {
				a.walkExpr(s.Value, typeCtx{})
			}
		} else {
			a.walkExpr(s.Key, typeCtx{})
			a.walkExpr(s.Value, typeCtx{})
		}
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.SwitchStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		a.walkExpr(s.Tag, typeCtx{})
		a.walkStmt(s.Body)
		a.popScope()
	case *ast.TypeSwitchStmt:
		a.pushScope()
		a.walkStmt(s.Init)
		var guardOrig, guardCanon string
		if as, ok := s.Assign.(*ast.AssignStmt); ok && as.Tok == token.DEFINE && len(as.Lhs) == 1 {
			for _, rhs := range as.Rhs {
				a.walkExpr(rhs, typeCtx{})
			}
			if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name != "" && id.Name != "_" {
				guardOrig = id.Name
				guardCanon = fmt.Sprintf("_v%d", a.localNext)
				a.localNext++
				id.Name = guardCanon
			}
		} else {
			a.walkStmt(s.Assign)
		}
		if s.Body != nil {
			for _, bodyStmt := range s.Body.List {
				cc, ok := bodyStmt.(*ast.CaseClause)
				if !ok {
					a.walkStmt(bodyStmt)
					continue
				}
				for _, expr := range cc.List {
					a.walkExpr(expr, typeCtx{})
				}
				a.pushScope()
				if guardOrig != "" {
					a.scopes[len(a.scopes)-1][guardOrig] = guardCanon
				}
				for _, inner := range cc.Body {
					a.walkStmt(inner)
				}
				a.popScope()
			}
		}
		a.popScope()
	case *ast.CaseClause:
		a.pushScope()
		for _, expr := range s.List {
			a.walkExpr(expr, typeCtx{})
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
		a.rewriteLabel(s.Label)
		a.walkStmt(s.Stmt)
	case *ast.BranchStmt:
		a.rewriteLabel(s.Label)
	case *ast.ExprStmt:
		a.walkExpr(s.X, typeCtx{})
	case *ast.ReturnStmt:
		for _, res := range s.Results {
			a.walkExpr(res, typeCtx{})
		}
	case *ast.DeferStmt:
		a.walkExpr(s.Call, typeCtx{})
	case *ast.GoStmt:
		a.walkExpr(s.Call, typeCtx{})
	case *ast.SendStmt:
		a.walkExpr(s.Chan, typeCtx{})
		a.walkExpr(s.Value, typeCtx{})
	case *ast.IncDecStmt:
		a.walkExpr(s.X, typeCtx{})
	}
}

func (a *alphaNormaliser) walkExpr(expr ast.Expr, expectedType typeCtx) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.Ident:
		a.rewriteIdent(e)
	case *ast.SelectorExpr:
		a.walkExpr(e.X, typeCtx{})
	case *ast.CompositeLit:
		a.walkExpr(e.Type, typeCtx{})
		litCtx := expectedType
		if e.Type != nil {
			litCtx = a.localTypeCtx(e.Type)
		}
		resolved := a.resolveCompositeContainer(litCtx)
		switch resolved.kind {
		case containerMap:
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					a.walkExpr(kv.Key, resolved.keyCtx)
					a.walkExpr(kv.Value, resolved.valCtx)
				} else {
					a.walkExpr(elt, resolved.valCtx)
				}
			}
		case containerArray:
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					a.walkExpr(kv.Key, typeCtx{})
					a.walkExpr(kv.Value, resolved.eltCtx)
				} else {
					a.walkExpr(elt, resolved.eltCtx)
				}
			}
		case containerStruct:
			for i, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					valCtx := typeCtx{}
					if fieldID, isFieldKey := kv.Key.(*ast.Ident); isFieldKey {
						if ft := structFieldType(resolved.structType, fieldID.Name); ft != nil {
							valCtx = resolved.structCtx.child(ft)
						}
					} else {
						a.walkExpr(kv.Key, typeCtx{})
					}
					a.walkExpr(kv.Value, valCtx)
				} else {
					valCtx := typeCtx{}
					if ft := structPositionalFieldType(resolved.structType, i); ft != nil {
						valCtx = resolved.structCtx.child(ft)
					}
					a.walkExpr(elt, valCtx)
				}
			}
		case containerUnknown:
			for _, elt := range e.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if _, isFieldKey := kv.Key.(*ast.Ident); !isFieldKey {
						a.walkExpr(kv.Key, typeCtx{})
					}
					a.walkExpr(kv.Value, typeCtx{})
				} else {
					a.walkExpr(elt, typeCtx{})
				}
			}
		}
	case *ast.KeyValueExpr:
		if _, isFieldKey := e.Key.(*ast.Ident); !isFieldKey {
			a.walkExpr(e.Key, typeCtx{})
		}
		a.walkExpr(e.Value, typeCtx{})
	case *ast.FuncLit:
		if e.Type != nil {
			a.walkFieldListTypes(e.Type.Params)
			a.walkFieldListTypes(e.Type.Results)
		}
		a.pushScope()
		a.pushLabelScope()
		if e.Type != nil {
			a.bindLocalFieldNames(e.Type.Params)
			a.bindLocalFieldNames(e.Type.Results)
		}
		if e.Body != nil {
			for _, inner := range e.Body.List {
				a.walkStmt(inner)
			}
		}
		a.popLabelScope()
		a.popScope()
	case *ast.CallExpr:
		a.walkExpr(e.Fun, typeCtx{})
		for _, arg := range e.Args {
			a.walkExpr(arg, typeCtx{})
		}
	case *ast.UnaryExpr:
		a.walkExpr(e.X, expectedType)
	case *ast.BinaryExpr:
		a.walkExpr(e.X, typeCtx{})
		a.walkExpr(e.Y, typeCtx{})
	case *ast.ParenExpr:
		a.walkExpr(e.X, expectedType)
	case *ast.StarExpr:
		a.walkExpr(e.X, typeCtx{})
	case *ast.IndexExpr:
		a.walkExpr(e.X, typeCtx{})
		a.walkExpr(e.Index, typeCtx{})
	case *ast.IndexListExpr:
		a.walkExpr(e.X, typeCtx{})
		for _, idx := range e.Indices {
			a.walkExpr(idx, typeCtx{})
		}
	case *ast.SliceExpr:
		a.walkExpr(e.X, typeCtx{})
		a.walkExpr(e.Low, typeCtx{})
		a.walkExpr(e.High, typeCtx{})
		a.walkExpr(e.Max, typeCtx{})
	case *ast.TypeAssertExpr:
		a.walkExpr(e.X, typeCtx{})
		a.walkExpr(e.Type, typeCtx{})
	case *ast.Ellipsis:
		a.walkExpr(e.Elt, typeCtx{})
	case *ast.ArrayType:
		a.walkExpr(e.Len, typeCtx{})
		a.walkExpr(e.Elt, typeCtx{})
	case *ast.MapType:
		a.walkExpr(e.Key, typeCtx{})
		a.walkExpr(e.Value, typeCtx{})
	case *ast.ChanType:
		a.walkExpr(e.Value, typeCtx{})
	case *ast.StructType:
		if e.Fields != nil {
			for _, f := range e.Fields.List {
				a.walkExpr(f.Type, typeCtx{})
			}
		}
	case *ast.InterfaceType:
		if e.Methods != nil {
			for _, f := range e.Methods.List {
				a.walkExpr(f.Type, typeCtx{})
			}
		}
	case *ast.FuncType:
		a.normaliseSignatureFieldList(e.Params)
		a.normaliseSignatureFieldList(e.Results)
	}
}

func (a *alphaNormaliser) normaliseSignatureFieldList(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	expanded := make([]*ast.Field, 0, len(fl.List))
	for _, f := range fl.List {
		a.walkExpr(f.Type, typeCtx{})
		count := len(f.Names)
		if count <= 1 {
			f.Names = nil
			expanded = append(expanded, f)
			continue
		}
		for range count {
			expanded = append(expanded, &ast.Field{Type: f.Type})
		}
	}
	fl.List = expanded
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
