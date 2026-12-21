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
			fix := "move the helper to its owning shared package"
			if dup.isTest && first.isTest {
				fix = "move the helper to a shared test-support package"
			}
			violations = append(violations, fmt.Sprintf(
				"%s:%d: duplicate function body %s (matches %s:%d %s); %s or mark deliberate copies with // dup-ok: <reason>",
				dup.rel, dup.line, dup.name, first.rel, first.line, first.name, fix,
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
	docOwner := make(map[*ast.Comment]*ast.FuncDecl)
	for _, decl := range pf.file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Body == nil || fd.Doc == nil {
			continue
		}
		for _, c := range fd.Doc.List {
			docOwner[c] = fd
		}
	}

	var violations []string
	exemptFuncs := make(map[*ast.FuncDecl]bool)
	invalidDupOK := make(map[*ast.FuncDecl]bool)
	for _, cg := range pf.file.Comments {
		for _, c := range cg.List {
			if !dupOKDirectiveRe.MatchString(c.Text) {
				continue
			}
			line := fset.PositionFor(c.Pos(), false).Line
			owner, attached := docOwner[c]
			if !attached {
				violations = append(violations, fmt.Sprintf("%s:%d: // dup-ok must be placed directly above a plain function declaration", pf.rel, line))
				continue
			}
			if !hasDupOKReason(c.Text) {
				invalidDupOK[owner] = true
				violations = append(violations, fmt.Sprintf("%s:%d: // dup-ok requires a non-empty reason (use // dup-ok: <reason>)", pf.rel, line))
				continue
			}
			exemptFuncs[owner] = true
		}
	}

	var out []funcBodyEntry
	for _, decl := range pf.file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Body == nil || (exemptFuncs[fd] && !invalidDupOK[fd]) {
			continue
		}
		bodyText, err := canonicalBody(fset, fd.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("canonicalise body %s.%s: %w", pf.rel, fd.Name.Name, err)
		}
		if strings.Count(bodyText, "\n")+1 < minDupBodyLines {
			continue
		}
		sum := sha256.Sum256([]byte(bodyText))
		out = append(out, funcBodyEntry{
			rel:    pf.rel,
			line:   fset.PositionFor(fd.Pos(), false).Line,
			name:   fd.Name.Name,
			isTest: pf.isTest,
			hash:   hex.EncodeToString(sum[:dupHashHexLen/2]),
		})
	}
	return violations, out, nil
}

func canonicalBody(fset *token.FileSet, body *ast.BlockStmt) (string, error) {
	cfg := printer.Config{Mode: printer.TabIndent, Tabwidth: 8}
	var raw bytes.Buffer
	if err := cfg.Fprint(&raw, fset, body); err != nil {
		return "", err
	}
	// Re-parsing with mode 0 strips comments attached to nested declarations and struct fields.
	cleanFile, err := parser.ParseFile(token.NewFileSet(), "", "package p\nfunc _() "+raw.String(), 0)
	if err != nil {
		return "", err
	}
	cleanFn, ok := cleanFile.Decls[0].(*ast.FuncDecl)
	if !ok || cleanFn.Body == nil {
		return "", errors.New("unexpected AST when canonicalising function body")
	}
	var canon bytes.Buffer
	if err := cfg.Fprint(&canon, token.NewFileSet(), cleanFn.Body); err != nil {
		return "", err
	}
	return strings.TrimSpace(canon.String()), nil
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
