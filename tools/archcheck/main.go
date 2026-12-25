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
	"path"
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
	datedNolintRe    = regexp.MustCompile(`\b20\d{2}-\d{2}-\d{2}\b`)
	nolintDirective  = regexp.MustCompile(`^(?://[\s/]*|/\*[\s/]*)nolint\b`)
	versionSuffixRe  = regexp.MustCompile(`^v[0-9]+$`)
	bannedDepPrefix  = []string{"github.com/aws/", "cloud.google.com/", "github.com/Azure/"}
	allowedDirectDep = map[string]bool{
		"github.com/coder/websocket": true,
		"github.com/spf13/cobra":     true,
		"gopkg.in/yaml.v3":           true,
		"modernc.org/sqlite":         true,
	}

	// Fail-closed allowlist of pure stdlib packages permitted inside internal/domain.
	allowedDomainStdlib = map[string]bool{
		"errors":       true,
		"fmt":          true,
		"math":         true,
		"net/url":      true,
		"path":         true,
		"regexp":       true,
		"sort":         true,
		"strconv":      true,
		"strings":      true,
		"time":         true,
		"unicode":      true,
		"unicode/utf8": true,
	}

	allowedInternalImports = map[string]map[string]bool{
		"internal/domain": {},
		"internal/security": {
			"internal/domain": true,
		},
		"internal/guidance": {
			"internal/domain":   true,
			"internal/security": true,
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
		"internal/gate": {
			"internal/domain":   true,
			"internal/security": true,
			"internal/store":    true,
		},
		"internal/routing": {
			"internal/domain":   true,
			"internal/security": true,
			"internal/store":    true,
		},
		"internal/nativeagent": {
			"internal/domain":   true,
			"internal/security": true,
			"internal/guidance": true,
			"internal/store":    true,
			"internal/proxy":    true,
			"internal/sandbox":  true,
			"internal/harness":  true,
		},
		"internal/scm": {
			"internal/domain":   true,
			"internal/security": true,
			"internal/store":    true,
			"internal/sandbox":  true,
			"internal/gate":     true,
		},
		"internal/ui":         {},
		"internal/pairclient": {},
		"internal/control": {
			"internal/domain":     true,
			"internal/security":   true,
			"internal/guidance":   true,
			"internal/store":      true,
			"internal/proxy":      true,
			"internal/sandbox":    true,
			"internal/harness":    true,
			"internal/gate":       true,
			"internal/routing":    true,
			"internal/telemetry":  true,
			"internal/ui":         true,
			"internal/pairclient": true,
		},
		"internal/auth": {
			"internal/domain":   true,
			"internal/security": true,
		},
		"internal/telemetry": {
			"internal/domain":   true,
			"internal/security": true,
		},
		"internal/bench": {
			"internal/domain":      true,
			"internal/security":    true,
			"internal/store":       true,
			"internal/proxy":       true,
			"internal/sandbox":     true,
			"internal/harness":     true,
			"internal/nativeagent": true,
			"internal/gate":        true,
			"internal/telemetry":   true,
		},
		"internal/craft": {
			"internal/domain":      true,
			"internal/security":    true,
			"internal/guidance":    true,
			"internal/store":       true,
			"internal/proxy":       true,
			"internal/sandbox":     true,
			"internal/harness":     true,
			"internal/nativeagent": true,
			"internal/routing":     true,
		},
		"cmd/oap": {
			"internal/domain":      true,
			"internal/security":    true,
			"internal/guidance":    true,
			"internal/store":       true,
			"internal/proxy":       true,
			"internal/sandbox":     true,
			"internal/harness":     true,
			"internal/nativeagent": true,
			"internal/gate":        true,
			"internal/routing":     true,
			"internal/scm":         true,
			"internal/ui":          true,
			"internal/pairclient":  true,
			"internal/control":     true,
			"internal/auth":        true,
			"internal/telemetry":   true,
			"internal/bench":       true,
			"internal/craft":       true,
		},
		"tools/archcheck": {},
		"tools/codemod":   {},
		"tools/mutate":    {},
	}

	allowedExternalImports = map[string]map[string]bool{
		"internal/domain":   {},
		"internal/security": {},
		"internal/guidance": {
			"gopkg.in/yaml.v3": true,
		},
		"internal/store": {
			"modernc.org/sqlite": true,
		},
		"internal/proxy": {
			"gopkg.in/yaml.v3": true,
		},
		"internal/sandbox": {
			"gopkg.in/yaml.v3": true,
		},
		"internal/harness":     {},
		"internal/nativeagent": {},
		"internal/gate":        {},
		"internal/routing":     {},
		"internal/scm":         {},
		"internal/ui":          {},
		"internal/pairclient":  {},
		"internal/control": {
			"github.com/coder/websocket": true,
			"gopkg.in/yaml.v3":           true,
		},
		"internal/auth":      {},
		"internal/telemetry": {},
		"internal/bench": {
			"gopkg.in/yaml.v3": true,
		},
		"internal/craft": {},
		"cmd/oap": {
			"github.com/spf13/cobra": true,
		},
		"tools/archcheck": {},
		"tools/codemod":   {},
		"tools/mutate":    {},
	}

	// Boundary error helpers requiring compile-time constant string reasons outside internal/security/errors.go & invariants.go.
	strictBoundaryErrorFns = map[string]int{
		"AuthDeniedError":     0,
		"PathDeniedError":     0,
		"CircuitTrippedError": 0,
		"InvalidInputError":   0,
		"UpstreamFailedError": 0,
		"PluginFailedError":   0,
		"SymlinkBlockedError": 0,
		"GateBlockedError":    0,
		"VerifyFailedError":   0,
		"SpawnBlockedError":   0,
		"MCPDeniedError":      0,
		"WebhookDeniedError":  0,
		"ScorerFailedError":   0,
		"OIDCDeniedError":     0,
		"CheckInvariant":      1,
	}

	// Enum-reasoned security helpers allowed scanner field values inside internal/security,
	// but also restricted to compile-time constants outside internal/security.
	enumBoundaryErrorFns = map[string]bool{
		"SecretBlockedError": true,
		"CanaryBlockedError": true,
	}

	// Interface/framework method allowlist not scanned as dead standalone exports.
	standardMethodNames = map[string]bool{
		"Error": true, "Unwrap": true, "String": true, "GoString": true, "Validate": true, "Valid": true,
		"Close": true, "Name": true, "Prepare": true, "Start": true, "Exec": true,
		"ExtractDiff": true, "Destroy": true, "SendInput": true, "Events": true,
		"Stop": true, "Rewrite": true, "AllowedPath": true, "ParseUsage": true,
		"CreateRun": true, "UpdateRun": true, "GetRun": true, "ListRuns": true, "ListRunsPage": true,
		"AppendEvent": true, "ListEvents": true, "ListEventsPage": true, "LatestEventSeq": true, "SaveDiff": true, "GetDiff": true,
		"CreateGate": true, "GetGate": true, "ListGates": true, "ResolveGate": true,
		"CountPendingGates": true, "RecordOutboundEvent": true, "CountOutboundEventsSince": true,
		"GetGateStats": true,
		"FetchMirror":  true, "PushBranch": true, "OpenPR": true, "Comment": true,
		"ListChildRuns": true, "UpsertSchedule": true, "GetSchedule": true, "ListSchedules": true,
		"DeleteSchedule": true, "AppendSteer": true, "ListSteer": true, "RecordDeliveryIfNew": true,
		"CreateQueuedRuns": true, "CreateWebhookRuns": true, "ClaimScheduleRuns": true,
		"CreateSpawnChild": true, "ResolveGateAndResumeSpawn": true, "ListRecoverableJobs": true,
		"LeaseQueuedJob": true, "ReleaseJobLease": true, "MarkLeasedRunRunning": true,
		"VerifyWorkerLease": true, "CompleteLeasedJob": true, "CancelRunIfUnleased": true,
		"CleanupWorkerLeases": true,
		"StartJob":            true, "SendSteer": true, "Wait": true,
		"ServeHTTP":   true,
		"VerifyToken": true, "Score": true, "Replay": true,
		"SaveSnapshot": true, "GetSnapshot": true,
		"SaveBenchReport": true, "SaveBenchReportWithDiffs": true, "CreateBenchReportWithDiffsAndGates": true, "GetBenchReport": true, "ListBenchReports": true,
		"SaveBenchVariantDiff": true, "GetBenchVariantDiff": true, "SaveRunUsage": true,
		"CreateGateIfCapacity": true, "ReservePublish": true, "FinalizePublishReservation": true,
		"UpsertPublication": true, "BeginPublicationAttempt": true, "TransitionPublication": true, "RenewPublicationLock": true, "ReleasePublicationLock": true,
		"GetPublicationByID": true, "GetPublicationByIntent": true, "ListPublications": true, "ListPublicationsPage": true, "ListPublicationsKeyset": true,
		"InspectBranch": true, "FindOpenPR": true,
		"ArmUnboundedLeases": true, "SetWorkerLeasesExpiry": true, "ResumeWorkerLeases": true, "ExpireStaleLeases": true,
		"AppendWorkerEventDedup": true, "BlockLeasedRun": true, "AckWorkerSteer": true, "GetLeasedDeliveredSteerSeq": true,
		"RecordWorkerSeen": true, "SetWorkerDraining": true, "SetScheduleEnabled": true,
		"IsAuthRevoked": true, "RecordAuthRevocation": true, "ConsumeAuthOnce": true,
		"CreateCraftSession": true, "UpdateCraftSession": true, "GetCraftSession": true, "ListCraftSessions": true,
		"AppendCraftEntry": true, "ListCraftEntries": true, "GetCraftBranch": true,
		"ForkCraftSession": true, "RewindCraftSession": true,
		"SaveCraftCheckpoint": true, "ListCraftCheckpoints": true,
		"AcquireRoutingClaim": true, "ReleaseRoutingClaim": true,
		"ReleaseRunRoutingClaims": true, "ListActiveRoutingClaims": true,
		"Detect": true, "Open": true, "NativeSessionID": true, "RunTurn": true,
		"Steer": true, "Queue": true, "Interrupt": true,
		"RecordEntry": true, "RecordContextEdit": true, "LoadBranch": true,
		"RecordSessionTouchedFiles": true, "ListSessionTouchedFiles": true, "SearchSessionMemory": true,
		"CreateCraftSessionWithEntriesAtomic": true,
		"UnmarshalYAML":                       true,
	}

	// Production code must never extract raw canary tokens; Token() is intentionally scoped to test fixtures.
	intentionalTestAccessors = map[string]bool{
		"internal/security.Token": true,
	}
)

type parsedFile struct {
	rel     string
	dirRel  string
	pkgName string
	isTest  bool
	file    *ast.File
}

type exportedDecl struct {
	pkgRel   string
	name     string
	isMethod bool
	loc      string
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fsFlags := flag.NewFlagSet("archcheck", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	rootDir := fsFlags.String("root", ".", "repository root directory")
	dupBaseline := fsFlags.String("dup-baseline", dupBaselineRelPath, "path to duplicate-body baseline file")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	violations, err := checkRepo(*rootDir, *dupBaseline)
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
	return checkRepo(root, dupBaselineRelPath)
}

func checkRepo(root, dupBaselinePath string) ([]string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}

	var violations []string
	modPath, modViolations, err := parseGoMod(filepath.Join(absRoot, "go.mod"))
	if err != nil {
		return nil, err
	}
	if modPath == "" {
		modPath = defaultModulePath
	}
	violations = append(violations, modViolations...)
	violations = append(violations, checkRepoHygiene(absRoot)...)

	fset, files, parseViolations, err := parseGoFiles(absRoot)
	if err != nil {
		return nil, err
	}
	violations = append(violations, parseViolations...)

	violations = append(violations, checkASTFiles(fset, modPath, files)...)
	violations = append(violations, checkDeadInternalExports(fset, modPath, files)...)
	dupViolations, err := checkDuplicateBodies(absRoot, modPath, fset, files, dupBaselinePath)
	if err != nil {
		return nil, err
	}
	violations = append(violations, dupViolations...)

	sort.Strings(violations)
	return violations, nil
}

func parseGoMod(modFile string) (string, []string, error) {
	raw, err := os.ReadFile(modFile) //nolint:gosec // static analyzer reads go.mod inside target repo root (2026-12-10)
	if err != nil {
		return "", nil, err
	}
	var modPath string
	var violations []string
	inRequireBlock := false
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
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
		if !isReqLine {
			continue
		}
		isIndirect := strings.Contains(line, "// indirect")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dep := fields[0]
		for _, pfx := range bannedDepPrefix {
			if strings.HasPrefix(dep, pfx) {
				violations = append(violations, fmt.Sprintf("go.mod:%d: forbidden cloud SDK dependency: %s", lineNo, dep))
			}
		}
		if !isIndirect && !allowedDirectDep[dep] {
			violations = append(violations, fmt.Sprintf("go.mod unapproved direct dependency: %s", dep))
		}
	}
	return modPath, violations, sc.Err()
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

func countFileLines(p string) (int, error) {
	raw, err := os.ReadFile(p) //nolint:gosec // reads repository documentation and example files for line limits (2026-12-10)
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

func parseGoFiles(absRoot string) (*token.FileSet, []parsedFile, []string, error) {
	fset := token.NewFileSet()
	var out []parsedFile
	var parseErrs []string
	err := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "testdata" || base == "node_modules" || base == "target" {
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
			file:    file,
		})
		return nil
	})
	return fset, out, parseErrs, err
}

func resolveImportLocalName(imp *ast.ImportSpec, impPath string) string {
	if imp.Name != nil {
		return imp.Name.Name
	}
	base := path.Base(impPath)
	if versionSuffixRe.MatchString(base) {
		parent := path.Base(path.Dir(impPath))
		return sanitizePkgIdent(parent)
	}
	if idx := strings.IndexByte(base, '.'); idx > 0 && versionSuffixRe.MatchString(base[idx+1:]) {
		return sanitizePkgIdent(base[:idx])
	}
	return sanitizePkgIdent(base)
}

func sanitizePkgIdent(raw string) string {
	return strings.ReplaceAll(raw, "-", "_")
}

func collectPackageStringConsts(files []parsedFile) map[string]map[string]bool {
	constsByPkg := make(map[string]map[string]bool)
	for _, pf := range files {
		if pf.isTest {
			continue
		}
		if constsByPkg[pf.dirRel] == nil {
			constsByPkg[pf.dirRel] = make(map[string]bool)
		}
		for _, decl := range pf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, id := range vs.Names {
					if i < len(vs.Values) && isCompileTimeConstantStringExpr(vs.Values[i], constsByPkg[pf.dirRel]) {
						constsByPkg[pf.dirRel][id.Name] = true
					}
				}
			}
		}
	}
	return constsByPkg
}

func checkASTFiles(fset *token.FileSet, modPath string, files []parsedFile) []string {
	var violations []string
	pkgConsts := collectPackageStringConsts(files)

	for _, pf := range files {
		_, approvedDir := allowedInternalImports[pf.dirRel]
		if !approvedDir {
			violations = append(violations, fmt.Sprintf("%s: unapproved package directory %s (not registered in layer DAG)", pf.rel, pf.dirRel))
		}

		aliases := make(map[string]string)
		for _, imp := range pf.file.Imports {
			if imp.Path == nil {
				continue
			}
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			pos := fset.Position(imp.Pos())
			localName := resolveImportLocalName(imp, impPath)
			if localName == "." && !pf.isTest {
				violations = append(violations, fmt.Sprintf("%s:%d: dot imports are forbidden outside tests (%s)", pf.rel, pos.Line, impPath))
			}
			if localName != "_" && localName != "." {
				aliases[localName] = impPath
			}
			if impPath == "C" {
				violations = append(violations, fmt.Sprintf("%s:%d: CGO import \"C\" is forbidden", pf.rel, pos.Line))
			}
			violations = append(violations, checkPackageImport(pf, modPath, impPath, pos.Line, approvedDir)...)
		}

		for _, cg := range pf.file.Comments {
			for _, c := range cg.List {
				if nolintDirective.MatchString(c.Text) {
					if !datedNolintRe.MatchString(c.Text) || !hasNolintReason(c.Text) {
						pos := fset.Position(c.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: //nolint must include both a reason comment and YYYY-MM-DD date", pf.rel, pos.Line))
					}
				}
				if msg, bad := checkTestGosecNolint(pf, fset, c); bad {
					violations = append(violations, msg)
				}
			}
		}

		if pf.isTest {
			continue
		}

		localConsts := pkgConsts[pf.dirRel]
		allowExit := strings.HasPrefix(pf.dirRel, "cmd/") || strings.HasPrefix(pf.dirRel, "tools/")
		ast.Inspect(pf.file, func(n ast.Node) bool {
			if cl, ok := n.(*ast.CompositeLit); ok {
				pos := fset.Position(cl.Pos())
				violations = append(violations, checkBoundaryContainerCompositeLit(pf, fset, modPath, pos.Line, cl, aliases, localConsts)...)
				return true
			}
			if as, ok := n.(*ast.AssignStmt); ok {
				pos := fset.Position(as.Pos())
				violations = append(violations, checkBoundaryFieldAssign(pf, modPath, pos.Line, as, aliases, localConsts)...)
				return true
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			pos := fset.Position(call.Pos())

			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				pkgIdent, ok := fn.X.(*ast.Ident)
				if !ok {
					return true
				}
				impPath, imported := aliases[pkgIdent.Name]
				if !imported {
					impPath = pkgIdent.Name
				}
				if (impPath == "os" || pkgIdent.Name == "os") && fn.Sel.Name == "Exit" && !allowExit {
					violations = append(violations, fmt.Sprintf("%s:%d: os.Exit forbidden outside cmd/ and tools/", pf.rel, pos.Line))
				}
				if impPath == modPath+"/internal/security" {
					violations = append(violations, checkBoundaryCall(pf, pos.Line, fn.Sel.Name, call.Args, localConsts, false)...)
				}
			case *ast.Ident:
				if pf.dirRel == "internal/security" {
					violations = append(violations, checkBoundaryCall(pf, pos.Line, fn.Name, call.Args, localConsts, true)...)
				}
			}
			return true
		})
	}
	return violations
}

func isBoundaryErrorTypeExpr(pf parsedFile, modPath string, expr ast.Expr, aliases map[string]string) bool {
	for {
		star, ok := expr.(*ast.StarExpr)
		if !ok {
			break
		}
		expr = star.X
	}
	switch typ := expr.(type) {
	case *ast.SelectorExpr:
		if pkgIdent, ok := typ.X.(*ast.Ident); ok && typ.Sel.Name == "BoundaryError" {
			return aliases[pkgIdent.Name] == modPath+"/internal/security"
		}
	case *ast.Ident:
		return pf.dirRel == "internal/security" && typ.Name == "BoundaryError"
	}
	return false
}

func validateBoundaryCompositeElts(pf parsedFile, line int, cl *ast.CompositeLit, localConsts map[string]bool) []string {
	for i, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && (k.Name == "code" || k.Name == "reason" || k.Name == "Code" || k.Name == "Reason") {
				if !isCompileTimeConstantStringExpr(kv.Value, localConsts) {
					return []string{fmt.Sprintf("%s:%d: dynamic or non-constant field %s in BoundaryError breaks value-free error invariant", pf.rel, line, k.Name)}
				}
			}
			continue
		}
		if i == 0 || i == 1 {
			if !isCompileTimeConstantStringExpr(elt, localConsts) {
				return []string{fmt.Sprintf("%s:%d: dynamic or non-constant field in BoundaryError breaks value-free error invariant", pf.rel, line)}
			}
		}
	}
	return nil
}

func checkBoundaryContainerCompositeLit(pf parsedFile, fset *token.FileSet, modPath string, _ int, cl *ast.CompositeLit, aliases map[string]string, localConsts map[string]bool) []string {
	if pf.rel == "internal/security/errors.go" || cl.Type == nil {
		return nil
	}
	return checkBoundaryTypedExpr(pf, fset, modPath, cl.Type, cl, aliases, localConsts)
}

func checkBoundaryTypedExpr(pf parsedFile, fset *token.FileSet, modPath string, expectedType ast.Expr, expr ast.Expr, aliases map[string]string, localConsts map[string]bool) []string {
	if expectedType == nil || expr == nil {
		return nil
	}
	// Strip pointer indirections on type & &expr when checking composite literals.
	for {
		star, ok := expectedType.(*ast.StarExpr)
		if !ok {
			break
		}
		expectedType = star.X
	}
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = unary.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	if cl.Type != nil {
		expectedType = cl.Type
		for {
			star, ok := expectedType.(*ast.StarExpr)
			if !ok {
				break
			}
			expectedType = star.X
		}
	}
	line := fset.Position(cl.Pos()).Line
	if isBoundaryErrorTypeExpr(pf, modPath, expectedType, aliases) {
		return validateBoundaryCompositeElts(pf, line, cl, localConsts)
	}

	var violations []string
	switch container := expectedType.(type) {
	case *ast.ArrayType:
		for _, elt := range cl.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				elt = kv.Value
			}
			violations = append(violations, checkBoundaryTypedExpr(pf, fset, modPath, container.Elt, elt, aliases, localConsts)...)
		}
	case *ast.MapType:
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			violations = append(violations, checkBoundaryTypedExpr(pf, fset, modPath, container.Key, kv.Key, aliases, localConsts)...)
			violations = append(violations, checkBoundaryTypedExpr(pf, fset, modPath, container.Value, kv.Value, aliases, localConsts)...)
		}
	}
	return violations
}

func checkBoundaryFieldAssign(pf parsedFile, _ string, line int, as *ast.AssignStmt, _ map[string]string, localConsts map[string]bool) []string {
	if pf.dirRel != "internal/security" || pf.rel == "internal/security/errors.go" {
		return nil
	}
	var violations []string
	for idx, lhs := range as.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		if sel.Sel.Name == "code" || sel.Sel.Name == "reason" || sel.Sel.Name == "Code" || sel.Sel.Name == "Reason" {
			if idx >= len(as.Rhs) || !isCompileTimeConstantStringExpr(as.Rhs[idx], localConsts) {
				violations = append(violations, fmt.Sprintf("%s:%d: dynamic post-construction write to BoundaryError.%s breaks value-free error invariant", pf.rel, line, sel.Sel.Name))
			}
		}
	}
	return violations
}

func checkBoundaryCall(pf parsedFile, line int, fnName string, args []ast.Expr, localConsts map[string]bool, samePkg bool) []string {
	if samePkg && (pf.rel == "internal/security/errors.go" || pf.rel == "internal/security/invariants.go") {
		return nil
	}
	var violations []string
	if fnName == "NewBoundaryError" {
		for idx := 1; idx <= 2 && idx < len(args); idx++ {
			if !isCompileTimeConstantStringExpr(args[idx], localConsts) {
				violations = append(violations, fmt.Sprintf("%s:%d: dynamic or non-constant value in security.%s breaks value-free error invariant", pf.rel, line, fnName))
				break
			}
		}
		return violations
	}
	if argIdx, isStrict := strictBoundaryErrorFns[fnName]; isStrict {
		if argIdx < len(args) && !isCompileTimeConstantStringExpr(args[argIdx], localConsts) {
			violations = append(violations, fmt.Sprintf("%s:%d: dynamic or non-constant value in security.%s breaks value-free error invariant", pf.rel, line, fnName))
		}
		return violations
	}
	if enumBoundaryErrorFns[fnName] {
		if !samePkg {
			for _, arg := range args {
				if !isCompileTimeConstantStringExpr(arg, localConsts) {
					violations = append(violations, fmt.Sprintf("%s:%d: dynamic or non-constant value in security.%s breaks value-free error invariant", pf.rel, line, fnName))
					break
				}
			}
		} else {
			for _, arg := range args {
				if hasForbiddenExprInEnumErr(arg) {
					violations = append(violations, fmt.Sprintf("%s:%d: dynamic call or concatenation in security.%s breaks value-free error invariant", pf.rel, line, fnName))
					break
				}
			}
		}
	}
	return violations
}

func hasForbiddenExprInEnumErr(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			found = true
			return false
		case *ast.BinaryExpr:
			if node.Op == token.ADD && (!isStringLiteral(node.X) || !isStringLiteral(node.Y)) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isCompileTimeConstantStringExpr(expr ast.Expr, localConsts map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return e.Kind == token.STRING
	case *ast.Ident:
		return localConsts[e.Name]
	case *ast.ParenExpr:
		return isCompileTimeConstantStringExpr(e.X, localConsts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return false
		}
		return isCompileTimeConstantStringExpr(e.X, localConsts) && isCompileTimeConstantStringExpr(e.Y, localConsts)
	default:
		return false
	}
}

func checkPackageImport(pf parsedFile, modPath, impPath string, line int, approvedDir bool) []string {
	var violations []string
	if !pf.isTest {
		if impPath == "math/rand" || impPath == "math/rand/v2" {
			violations = append(violations, fmt.Sprintf("%s:%d: non-test code must not import %s", pf.rel, line, impPath))
		}
		if strings.HasPrefix(pf.dirRel, "internal/domain") && !strings.HasPrefix(impPath, modPath+"/") {
			if !allowedDomainStdlib[impPath] {
				violations = append(violations, fmt.Sprintf("%s:%d: internal/domain cannot import I/O or non-pure package %s", pf.rel, line, impPath))
			}
		}

		if approvedDir {
			internalPrefix := modPath + "/internal/"
			if strings.HasPrefix(impPath, internalPrefix) {
				targetLayer := "internal/" + strings.SplitN(strings.TrimPrefix(impPath, internalPrefix), "/", 2)[0]
				allowed := allowedInternalImports[pf.dirRel]
				if targetLayer != pf.dirRel && !allowed[targetLayer] {
					violations = append(violations, fmt.Sprintf("%s:%d: forbidden layer dependency %s -> %s", pf.rel, line, pf.dirRel, targetLayer))
				}
				return violations
			}
		}
	}

	if approvedDir && isExternalImport(modPath, impPath) {
		if strings.HasPrefix(pf.dirRel, "tools/") {
			violations = append(violations, fmt.Sprintf("%s:%d: tools packages must be zero-external-dep, found %s", pf.rel, line, impPath))
			return violations
		}
		allowedExt := allowedExternalImports[pf.dirRel]
		if !allowedExt[impPath] {
			violations = append(violations, fmt.Sprintf("%s:%d: unapproved external import %s in %s", pf.rel, line, impPath, pf.dirRel))
		}
	}
	return violations
}

func isExternalImport(modPath, impPath string) bool {
	if impPath == modPath || strings.HasPrefix(impPath, modPath+"/") {
		return false
	}
	first := strings.SplitN(impPath, "/", 2)[0]
	return strings.Contains(first, ".")
}

func hasNolintReason(text string) bool {
	loc := nolintDirective.FindStringIndex(text)
	if loc == nil {
		return false
	}
	rest := text[loc[1]:]
	rest = strings.TrimSuffix(rest, "*/")
	var reason string
	if idx := strings.Index(rest, "//"); idx >= 0 {
		reason = rest[idx+2:]
	} else if strings.HasPrefix(strings.TrimSpace(rest), ":") {
		fields := strings.Fields(rest)
		if len(fields) > 1 {
			reason = strings.Join(fields[1:], " ")
		}
	} else {
		reason = rest
	}
	withoutDate := strings.TrimSpace(datedNolintRe.ReplaceAllString(reason, ""))
	withoutPunct := strings.Trim(withoutDate, "()[]{}:-., \t")
	return len(withoutPunct) >= 3
}

func isStringLiteral(expr ast.Expr) bool {
	lit, ok := expr.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

func checkDeadInternalExports(fset *token.FileSet, modPath string, files []parsedFile) []string {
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
					pos := fset.Position(d.Name.Pos())
					declPositions[d.Name.Pos()] = true
					decls = append(decls, exportedDecl{
						pkgRel:   pf.dirRel,
						name:     d.Name.Name,
						isMethod: d.Recv != nil,
						loc:      fmt.Sprintf("%s:%d", pf.rel, pos.Line),
					})
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							pos := fset.Position(s.Name.Pos())
							declPositions[s.Name.Pos()] = true
							decls = append(decls, exportedDecl{
								pkgRel: pf.dirRel,
								name:   s.Name.Name,
								loc:    fmt.Sprintf("%s:%d", pf.rel, pos.Line),
							})
						}
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.IsExported() {
								pos := fset.Position(id.Pos())
								declPositions[id.Pos()] = true
								decls = append(decls, exportedDecl{
									pkgRel: pf.dirRel,
									name:   id.Name,
									loc:    fmt.Sprintf("%s:%d", pf.rel, pos.Line),
								})
							}
						}
					}
				}
			}
		}
	}

	// Count ONLY non-test production references so test-only exports fail the dead-export check:
	// - Package-level symbols require qualified `internalAlias.Symbol` or same-package refs.
	// - Methods allow receiver selector refs `expr.Method` when receiver is not an external/stdlib pkg ident.
	pkgRefs := make(map[string]map[string]int)
	methodRefs := make(map[string]int)
	addPkgRef := func(pkgRel, name string) {
		if pkgRefs[pkgRel] == nil {
			pkgRefs[pkgRel] = make(map[string]int)
		}
		pkgRefs[pkgRel][name]++
	}

	for _, pf := range files {
		if pf.isTest {
			continue
		}
		internalAliasToPkg := make(map[string]string)
		nonInternalAliases := make(map[string]bool)
		for _, imp := range pf.file.Imports {
			if imp.Path == nil {
				continue
			}
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			local := resolveImportLocalName(imp, impPath)
			if local == "_" || local == "." {
				continue
			}
			prefix := modPath + "/"
			if strings.HasPrefix(impPath, prefix) {
				target := strings.TrimPrefix(impPath, prefix)
				if strings.HasPrefix(target, "internal/") {
					internalAliasToPkg[local] = target
					continue
				}
			}
			nonInternalAliases[local] = true
		}

		selectorChildren := make(map[token.Pos]bool)
		ast.Inspect(pf.file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !sel.Sel.IsExported() {
				return true
			}
			selectorChildren[sel.Sel.Pos()] = true
			if pkgIdent, ok := sel.X.(*ast.Ident); ok {
				if targetPkg, isInternalPkg := internalAliasToPkg[pkgIdent.Name]; isInternalPkg {
					addPkgRef(targetPkg, sel.Sel.Name)
					methodRefs[sel.Sel.Name]++
					return true
				}
				if nonInternalAliases[pkgIdent.Name] {
					return true
				}
			}
			methodRefs[sel.Sel.Name]++
			return true
		})

		ast.Inspect(pf.file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || !id.IsExported() || declPositions[id.Pos()] || selectorChildren[id.Pos()] {
				return true
			}
			if strings.HasPrefix(pf.dirRel, "internal/") {
				addPkgRef(pf.dirRel, id.Name)
			}
			return true
		})
	}

	seen := make(map[string]bool)
	var violations []string
	for _, decl := range decls {
		key := decl.pkgRel + "." + decl.name
		if seen[key] || intentionalTestAccessors[key] {
			continue
		}
		seen[key] = true
		count := pkgRefs[decl.pkgRel][decl.name]
		if decl.isMethod {
			count = methodRefs[decl.name]
		}
		if count == 0 {
			violations = append(violations, fmt.Sprintf("%s: dead exported symbol %s has zero production references", decl.loc, key))
		}
	}
	return violations
}
