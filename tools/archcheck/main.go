// Command archcheck enforces structural, dependency, security, and hygiene invariants across Go ASTs and repo files.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultModulePath = "github.com/mattpjohnston/open-agent-platform"
	maxAgentsLines    = 100
	maxRalphLines     = 150
)

var (
	datedNolintRe = regexp.MustCompile(`\b20\d{2}-\d{2}-\d{2}\b`)

	allowedDirectDeps = map[string]bool{
		"github.com/spf13/cobra": true,
		"gopkg.in/yaml.v3":       true,
		"modernc.org/sqlite":     true,
	}

	forbiddenDomainStdlib = map[string]bool{
		"os":           true,
		"io":           true,
		"io/fs":        true,
		"net/http":     true,
		"database/sql": true,
		"os/exec":      true,
		"syscall":      true,
	}

	allowedInternalImports = map[string]map[string]bool{
		"internal/domain": {},
		"internal/security": {
			"internal/domain": true,
		},
		"internal/store": {
			"internal/domain":   true,
			"internal/security": true,
		},
		"internal/proxy": {
			"internal/domain":   true,
			"internal/security": true,
		},
		"internal/sandbox": {
			"internal/domain":   true,
			"internal/security": true,
			"internal/proxy":    true,
		},
		"internal/harness": {
			"internal/domain":   true,
			"internal/security": true,
			"internal/sandbox":  true,
		},
	}

	allowedExternalImports = map[string]map[string]bool{
		"internal/domain":   {},
		"internal/security": {},
		"internal/store": {
			"modernc.org/sqlite": true,
		},
		"internal/proxy": {
			"gopkg.in/yaml.v3": true,
		},
		"internal/sandbox": {
			"gopkg.in/yaml.v3": true,
		},
		"internal/harness": {},
		"cmd/oap": {
			"github.com/spf13/cobra": true,
		},
	}

	boundaryErrorFns = map[string]bool{
		"AuthDeniedError":     true,
		"PathDeniedError":     true,
		"CircuitTrippedError": true,
		"InvalidInputError":   true,
		"UpstreamFailedError": true,
		"PluginFailedError":   true,
		"NewBoundaryError":    true,
		"SecretBlockedError":  true,
		"SymlinkBlockedError": true,
		"CanaryBlockedError":  true,
	}

	// Interface/framework method allowlist not scanned as dead standalone exports.
	standardMethodNames = map[string]bool{
		"Error": true, "Unwrap": true, "String": true, "GoString": true, "Validate": true, "Valid": true,
		"Close": true, "Name": true, "Prepare": true, "Start": true, "Exec": true,
		"ExtractDiff": true, "Destroy": true, "SendInput": true, "Events": true,
		"Stop": true, "Rewrite": true, "AllowedPath": true, "ParseUsage": true,
		"CreateRun": true, "UpdateRun": true, "GetRun": true, "ListRuns": true,
		"AppendEvent": true, "ListEvents": true, "SaveDiff": true, "GetDiff": true,
		"ServeHTTP": true,
	}
)

type parsedFile struct {
	rel     string
	dirRel  string
	pkgName string
	isTest  bool
	fset    *token.FileSet
	file    *ast.File
}

type exportedDecl struct {
	pkgRel  string
	name    string
	declPos token.Pos
	loc     string
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fsFlags := flag.NewFlagSet("archcheck", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	rootDir := fsFlags.String("root", ".", "repository root directory")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	violations, err := CheckRepo(*rootDir)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "archcheck error: %v\n", err)
		return 1
	}
	for _, v := range violations {
		_, _ = fmt.Fprintf(os.Stderr, "archcheck: %s\n", v)
	}
	if len(violations) > 0 {
		return 1
	}
	return 0
}

// CheckRepo validates all architectural, boundary, dependency, dead-export, and hygiene rules under root.
func CheckRepo(root string) ([]string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}

	var violations []string
	modPath, directDeps, err := parseGoMod(filepath.Join(absRoot, "go.mod"))
	if err != nil {
		return nil, err
	}
	if modPath == "" {
		modPath = defaultModulePath
	}

	for _, dep := range directDeps {
		if !allowedDirectDeps[dep] {
			violations = append(violations, fmt.Sprintf("go.mod unapproved direct dependency: %s", dep))
		}
	}

	violations = append(violations, checkRepoHygiene(absRoot)...)

	files, parseViolations, err := parseGoFiles(absRoot)
	if err != nil {
		return nil, err
	}
	violations = append(violations, parseViolations...)

	violations = append(violations, checkASTFiles(absRoot, modPath, files)...)
	violations = append(violations, checkDeadInternalExports(modPath, files)...)

	sort.Strings(violations)
	return violations, nil
}

func parseGoMod(modFile string) (string, []string, error) {
	raw, err := os.ReadFile(modFile) //nolint:gosec // static analyzer reads go.mod inside target repo root (2026-12-10)
	if err != nil {
		return "", nil, err
	}
	var modPath string
	var directDeps []string
	inRequireBlock := false
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "module ") {
			modPath = strings.TrimSpace(strings.TrimPrefix(line, "module "))
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}
		isReqLine := inRequireBlock
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
			isReqLine = true
		}
		if !isReqLine || strings.Contains(line, "// indirect") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			directDeps = append(directDeps, fields[0])
		}
	}
	return modPath, directDeps, sc.Err()
}

func checkRepoHygiene(absRoot string) []string {
	var violations []string
	_ = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			violations = append(violations, fmt.Sprintf("walk error: %v", werr))
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), ".mcp.json") {
			rel, _ := filepath.Rel(absRoot, p)
			violations = append(violations, fmt.Sprintf("banned .mcp.json file present: %s", filepath.ToSlash(rel)))
		}
		return nil
	})

	if lines, err := countFileLines(filepath.Join(absRoot, "AGENTS.md")); err != nil {
		violations = append(violations, "AGENTS.md is missing")
	} else if lines >= maxAgentsLines {
		violations = append(violations, fmt.Sprintf("AGENTS.md has %d lines (must be <%d)", lines, maxAgentsLines))
	}

	ralphPath := filepath.Join(absRoot, "examples", "ralph-loop", "ralph.py")
	if lines, err := countFileLines(ralphPath); err != nil {
		violations = append(violations, "examples/ralph-loop/ralph.py is missing")
	} else if lines >= maxRalphLines {
		violations = append(violations, fmt.Sprintf("examples/ralph-loop/ralph.py has %d lines (must be <%d)", lines, maxRalphLines))
	}

	for _, hook := range []string{"pre-commit", "pre-push"} {
		hp := filepath.Join(absRoot, ".githooks", hook)
		info, err := os.Stat(hp)
		if err != nil {
			violations = append(violations, fmt.Sprintf(".githooks/%s is missing", hook))
		} else if info.Mode()&0o111 == 0 {
			violations = append(violations, fmt.Sprintf(".githooks/%s is not executable", hook))
		}
	}

	return violations
}

func countFileLines(path string) (int, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // reads repository documentation and example files for line limits (2026-12-10)
	if err != nil {
		return 0, err
	}
	if len(raw) == 0 {
		return 0, nil
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	count := 0
	for sc.Scan() {
		count++
	}
	return count, sc.Err()
}

func parseGoFiles(absRoot string) ([]parsedFile, []string, error) {
	var out []parsedFile
	var parseErrs []string
	err := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, werr error) error {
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
			parseErrs = append(parseErrs, fmt.Sprintf("parse failure in %s: %v", relSlash, perr))
			return nil
		}
		dirSlash := filepath.ToSlash(filepath.Dir(relSlash))
		out = append(out, parsedFile{
			rel:     relSlash,
			dirRel:  dirSlash,
			pkgName: file.Name.Name,
			isTest:  strings.HasSuffix(d.Name(), "_test.go"),
			fset:    fset,
			file:    file,
		})
		return nil
	})
	return out, parseErrs, err
}

func checkASTFiles(_, modPath string, files []parsedFile) []string {
	var violations []string
	for _, pf := range files {
		for _, imp := range pf.file.Imports {
			if imp.Path == nil {
				continue
			}
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			pos := pf.fset.Position(imp.Pos())
			if impPath == "C" {
				violations = append(violations, fmt.Sprintf("%s:%d: CGO import \"C\" is forbidden", pf.rel, pos.Line))
			}
			if !pf.isTest {
				if impPath == "math/rand" || impPath == "math/rand/v2" {
					violations = append(violations, fmt.Sprintf("%s:%d: non-test code must not import %s", pf.rel, pos.Line, impPath))
				}
				violations = append(violations, checkLayerImport(pf, modPath, impPath, pos.Line)...)
			}
		}

		for _, cg := range pf.file.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "//nolint") {
					if !datedNolintRe.MatchString(c.Text) || !hasNolintReason(c.Text) {
						pos := pf.fset.Position(c.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: //nolint must include both a reason comment and YYYY-MM-DD date", pf.rel, pos.Line))
					}
				}
			}
		}

		if pf.isTest {
			continue
		}

		allowExit := strings.HasPrefix(pf.dirRel, "cmd/") || strings.HasPrefix(pf.dirRel, "tools/")
		ast.Inspect(pf.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pos := pf.fset.Position(call.Pos())
			if pkgIdent.Name == "os" && sel.Sel.Name == "Exit" && !allowExit {
				violations = append(violations, fmt.Sprintf("%s:%d: os.Exit forbidden outside cmd/ and tools/", pf.rel, pos.Line))
			}
			if pkgIdent.Name == "security" && boundaryErrorFns[sel.Sel.Name] {
				for _, arg := range call.Args {
					if hasDynamicInterpolation(arg) {
						violations = append(violations, fmt.Sprintf("%s:%d: dynamic interpolation in security.%s breaks value-free error invariant", pf.rel, pos.Line, sel.Sel.Name))
					}
				}
			}
			return true
		})
	}
	return violations
}

func checkLayerImport(pf parsedFile, modPath, impPath string, line int) []string {
	var violations []string
	if strings.HasPrefix(pf.dirRel, "internal/domain") && forbiddenDomainStdlib[impPath] {
		violations = append(violations, fmt.Sprintf("%s:%d: internal/domain cannot import I/O stdlib package %s", pf.rel, line, impPath))
	}

	internalPrefix := modPath + "/internal/"
	if strings.HasPrefix(impPath, internalPrefix) {
		targetLayer := "internal/" + strings.SplitN(strings.TrimPrefix(impPath, internalPrefix), "/", 2)[0]
		if allowed, ok := allowedInternalImports[pf.dirRel]; ok && targetLayer != pf.dirRel {
			if !allowed[targetLayer] {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden layer dependency %s -> %s", pf.rel, line, pf.dirRel, targetLayer))
			}
		}
		return violations
	}

	if isExternalImport(impPath) {
		if strings.HasPrefix(pf.dirRel, "tools/") {
			violations = append(violations, fmt.Sprintf("%s:%d: tools packages must be zero-external-dep, found %s", pf.rel, line, impPath))
			return violations
		}
		if allowedExt, ok := allowedExternalImports[pf.dirRel]; ok {
			if !allowedExt[impPath] {
				violations = append(violations, fmt.Sprintf("%s:%d: unapproved external import %s in %s", pf.rel, line, impPath, pf.dirRel))
			}
		}
	}
	return violations
}

func isExternalImport(impPath string) bool {
	first := strings.SplitN(impPath, "/", 2)[0]
	return strings.Contains(first, ".")
}

func hasNolintReason(text string) bool {
	idx := strings.Index(text, "//nolint")
	if idx < 0 {
		return false
	}
	rest := text[idx:]
	slashIdx := strings.Index(rest[len("//nolint"):], "//")
	if slashIdx < 0 {
		return false
	}
	commentBody := strings.TrimSpace(rest[len("//nolint")+slashIdx+2:])
	withoutDate := strings.TrimSpace(datedNolintRe.ReplaceAllString(commentBody, ""))
	withoutPunct := strings.Trim(withoutDate, "()[]{}:-., ")
	return len(withoutPunct) >= 3
}

func hasDynamicInterpolation(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" && sel.Sel.Name == "Sprintf" {
				return true
			}
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			if !isStringLiteral(e.X) || !isStringLiteral(e.Y) {
				return true
			}
		}
		return hasDynamicInterpolation(e.X) || hasDynamicInterpolation(e.Y)
	case *ast.ParenExpr:
		return hasDynamicInterpolation(e.X)
	}
	return false
}

func isStringLiteral(expr ast.Expr) bool {
	lit, ok := expr.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

func checkDeadInternalExports(modPath string, files []parsedFile) []string {
	var decls []exportedDecl
	declPositions := make(map[token.Pos]bool)
	for _, pf := range files {
		if pf.isTest || !strings.HasPrefix(pf.dirRel, "internal/") {
			continue
		}
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv != nil && standardMethodNames[d.Name.Name] {
					continue
				}
				if d.Name.IsExported() {
					pos := pf.fset.Position(d.Name.Pos())
					declPositions[d.Name.Pos()] = true
					decls = append(decls, exportedDecl{
						pkgRel:  pf.dirRel,
						name:    d.Name.Name,
						declPos: d.Name.Pos(),
						loc:     fmt.Sprintf("%s:%d", pf.rel, pos.Line),
					})
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							pos := pf.fset.Position(s.Name.Pos())
							declPositions[s.Name.Pos()] = true
							decls = append(decls, exportedDecl{
								pkgRel:  pf.dirRel,
								name:    s.Name.Name,
								declPos: s.Name.Pos(),
								loc:     fmt.Sprintf("%s:%d", pf.rel, pos.Line),
							})
						}
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.IsExported() {
								pos := pf.fset.Position(id.Pos())
								declPositions[id.Pos()] = true
								decls = append(decls, exportedDecl{
									pkgRel:  pf.dirRel,
									name:    id.Name,
									declPos: id.Pos(),
									loc:     fmt.Sprintf("%s:%d", pf.rel, pos.Line),
								})
							}
						}
					}
				}
			}
		}
	}

	// Count all AST identifier references outside declaration positions:
	// - selector references from external callers/tests importing pkgRel
	// - same-package references (e.g. constructors returning SQLiteStore or test callers)
	identRefsByPkg := make(map[string]map[string]int)
	addRef := func(pkgRel, name string) {
		if identRefsByPkg[pkgRel] == nil {
			identRefsByPkg[pkgRel] = make(map[string]int)
		}
		identRefsByPkg[pkgRel][name]++
	}

	for _, pf := range files {
		importsInternal := make(map[string]bool)
		for _, imp := range pf.file.Imports {
			if imp.Path == nil {
				continue
			}
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			prefix := modPath + "/"
			if strings.HasPrefix(impPath, prefix) {
				target := strings.TrimPrefix(impPath, prefix)
				if strings.HasPrefix(target, "internal/") {
					importsInternal[target] = true
				}
			}
		}

		ast.Inspect(pf.file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || !id.IsExported() || declPositions[id.Pos()] {
				return true
			}
			if strings.HasPrefix(pf.dirRel, "internal/") {
				addRef(pf.dirRel, id.Name)
			}
			for targetPkg := range importsInternal {
				addRef(targetPkg, id.Name)
			}
			return true
		})
	}

	seen := make(map[string]bool)
	var violations []string
	for _, decl := range decls {
		key := decl.pkgRel + "." + decl.name
		if seen[key] {
			continue
		}
		seen[key] = true
		if identRefsByPkg[decl.pkgRel][decl.name] == 0 {
			violations = append(violations, fmt.Sprintf("%s: dead exported symbol %s.%s has zero references in repo", decl.loc, decl.pkgRel, decl.name))
		}
	}
	return violations
}
