// Command mutate performs AST-based semantic mutation testing over Go source files.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type mutTarget struct {
	File     string
	Pkg      string
	RunRegex string
}

type mutantSpec struct {
	target   mutTarget
	index    int
	line     int
	desc     string
	mutated  []byte
	original []byte
}

type mutantResult struct {
	spec   mutantSpec
	killed bool
	errMsg string
}

func gateTargets() []mutTarget {
	return []mutTarget{
		{
			File:     "internal/domain/refined.go",
			Pkg:      "./internal/domain",
			RunRegex: "TestRunLifecycle|TestPropertyDomain|TestRepoConfig",
		},
		{
			File:     "internal/domain/bench.go",
			Pkg:      "./internal/domain",
			RunRegex: "TestBenchRefinementsAndVerdictAggregation",
		},
		{
			File:     "internal/proxy/breaker.go",
			Pkg:      "./internal/proxy",
			RunRegex: "TestCraftModeUnlimitedVsChoreModeBreakers|TestPropertyBreaker|TestDeterministicSimulationBreakerReplay",
		},
		{
			File:     "internal/security/errors.go",
			Pkg:      "./internal/security",
			RunRegex: "TestBoundaryErrorAndInvariants|TestCanaryScanAndValueFreeErrors|TestSecretBackstopDetectsAllVariantsAndIsValueFree",
		},
		{
			File:     "internal/security/invariants.go",
			Pkg:      "./internal/security",
			RunRegex: "TestBoundaryErrorAndInvariants",
		},
	}
}

func deepTargets() []mutTarget {
	targets := gateTargets()
	return append(targets,
		mutTarget{
			File:     "internal/domain/types.go",
			Pkg:      "./internal/domain",
			RunRegex: ".",
		},
		mutTarget{
			File:     "internal/security/diff.go",
			Pkg:      "./internal/security",
			RunRegex: "TestExtractSafeDiffFiles",
		},
		mutTarget{
			File:     "internal/sandbox/command.go",
			Pkg:      "./internal/sandbox",
			RunRegex: "TestCommandDiffParserAndRunnerEdges|TestCommandRunner|TestVerifyPatchCommandRunner|TestDifferentialPluginDiffAgainstGitApply|TestTrackedGitignoredFileCapturedAndPluginOmissionRejected|TestSandboxRunnerContractSuite/command",
		},
		mutTarget{
			File:     "internal/gate/pacing.go",
			Pkg:      "./internal/gate",
			RunRegex: "TestPacingBudgetAndQueue",
		},
		mutTarget{
			File:     "internal/gate/scope.go",
			Pkg:      "./internal/gate",
			RunRegex: "TestEvaluateDiffScopeContracts|TestPropertyGateScopeDominanceAndWindowNextOpen",
		},
		mutTarget{
			File:     "internal/control/queue.go",
			Pkg:      "./internal/control",
			RunRegex: "TestPriorityQueueCraftPreemptsChoreAndLabels|TestDeterministicSimulationControlReplay",
		},
		mutTarget{
			File:     "internal/proxy/mcp_proxy.go",
			Pkg:      "./internal/proxy",
			RunRegex: "TestCheckRepoMCPBlocked|TestMCPProxy",
		},
		mutTarget{
			File:     "internal/auth/oidc.go",
			Pkg:      "./internal/auth",
			RunRegex: "TestOIDC",
		},
		mutTarget{
			File:     "internal/bench/scorer.go",
			Pkg:      "./internal/bench",
			RunRegex: "TestCommandScorerFailClosedContracts|TestVerifyScorerContracts|TestReplayABIsolationThreeWayScorersAndGates",
		},
	)
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fsFlags := flag.NewFlagSet("mutate", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	rootDir := fsFlags.String("root", ".", "repository root directory")
	gateMode := fsFlags.Bool("gate", true, "run fast critical security/policy mutation gate")
	allMode := fsFlags.Bool("all", false, "run extended mutation suite across domain types and diff parser")
	minScore := fsFlags.Int("min-score", 85, "minimum required mutation kill percentage (0-100)")
	workers := fsFlags.Int("workers", minWorkers(runtime.GOMAXPROCS(0), 8), "parallel mutation test workers")
	verbose := fsFlags.Bool("verbose", false, "print surviving mutants")
	var customTargets stringSliceFlag
	fsFlags.Var(&customTargets, "target", "custom mutation target file:pkg[:runRegex]")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	var targets []mutTarget
	switch {
	case len(customTargets) > 0:
		for _, spec := range customTargets {
			mt, err := parseTargetFlag(spec)
			if err != nil {
				_, _ = fmt.Fprintln(os.Stderr, err)
				return 2
			}
			targets = append(targets, mt)
		}
	case *allMode:
		targets = deepTargets()
	case *gateMode:
		targets = gateTargets()
	default:
		targets = gateTargets()
	}

	absRoot, err := filepath.Abs(*rootDir)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "mutate: invalid root: %v\n", err)
		return 1
	}

	stats, err := ExecuteTargets(absRoot, targets, *workers)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "mutate: %v\n", err)
		return 1
	}

	killed := 0
	var survived []mutantResult
	for _, r := range stats {
		if r.killed {
			killed++
		} else {
			survived = append(survived, r)
		}
	}
	total := len(stats)
	score := 100
	if total > 0 {
		score = (killed * 100) / total
	}
	_, _ = fmt.Fprintf(os.Stdout, "mutate: %d/%d mutants killed (%d%%, min=%d%%)\n", killed, total, score, *minScore)

	if *verbose || score < *minScore {
		for _, s := range survived {
			_, _ = fmt.Fprintf(os.Stderr, "  SURVIVED %s:%d (%s)\n", s.spec.target.File, s.spec.line, s.spec.desc)
		}
	}
	if score < *minScore {
		return 1
	}
	return 0
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func parseTargetFlag(spec string) (mutTarget, error) {
	parts := strings.SplitN(spec, ":", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return mutTarget{}, fmt.Errorf("invalid --target %q: expected file:pkg[:runRegex]", spec)
	}
	regex := ""
	if len(parts) == 3 {
		regex = parts[2]
	}
	return mutTarget{File: parts[0], Pkg: parts[1], RunRegex: regex}, nil
}

func minWorkers(a, b int) int {
	if a < 1 {
		return 1
	}
	if a < b {
		return a
	}
	return b
}

// ExecuteTargets enumerates semantic AST mutants across targets and executes them
// concurrently across isolated copies of root.
func ExecuteTargets(root string, targets []mutTarget, workerCount int) ([]mutantResult, error) {
	if workerCount < 1 {
		workerCount = 1
	}

	// Verify baseline passes before running mutants so broken baseline tests never look like kills.
	for _, tgt := range targets {
		if err := runGoTest(root, tgt, ""); err != nil {
			return nil, fmt.Errorf("baseline test failed for %s (%s): %w", tgt.File, tgt.Pkg, err)
		}
	}

	var mutants []mutantSpec
	for _, tgt := range targets {
		found, err := collectMutants(filepath.Join(root, tgt.File), tgt)
		if err != nil {
			return nil, err
		}
		mutants = append(mutants, found...)
	}
	if len(mutants) == 0 {
		return nil, fmt.Errorf("zero mutants generated for targets")
	}
	mutants = reindexMutants(mutants)

	if workerCount > len(mutants) {
		workerCount = len(mutants)
	}

	cacheDir := resolveGoCache()
	jobs := make(chan mutantSpec, len(mutants))
	for _, m := range mutants {
		jobs <- m
	}
	close(jobs)

	results := make([]mutantResult, len(mutants))
	errCh := make(chan error, workerCount)
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wsDir, err := os.MkdirTemp("", "oap-mut-")
			if err != nil {
				errCh <- err
				return
			}
			defer func() { _ = os.RemoveAll(wsDir) }()
			if err := copyWorkspace(root, wsDir); err != nil {
				errCh <- err
				return
			}

			for m := range jobs {
				targetPath := filepath.Join(wsDir, m.target.File)
				if err := os.WriteFile(targetPath, m.mutated, 0o600); err != nil { //nolint:gosec // mutation worker overwrites target copy inside temp dir (2026-12-10)
					errCh <- err
					return
				}
				testErr := runGoTest(wsDir, m.target, cacheDir)
				_ = os.WriteFile(targetPath, m.original, 0o600) //nolint:gosec // restore original bytes before next mutant (2026-12-10)

				res := mutantResult{
					spec:   m,
					killed: testErr != nil,
				}
				if testErr != nil {
					res.errMsg = testErr.Error()
				}
				results[m.index] = res
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

func collectMutants(filePath string, tgt mutTarget) ([]mutantSpec, error) {
	origBytes, err := os.ReadFile(filePath) //nolint:gosec // reads source file inside repo root for AST mutation (2026-12-10)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, origBytes, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	type mutPoint struct {
		line  int
		desc  string
		apply func() (restore func())
	}
	var points []mutPoint

	binaryOpMutations := map[token.Token]struct {
		alt  token.Token
		desc string
	}{
		token.EQL:  {token.NEQ, "== -> !="},
		token.NEQ:  {token.EQL, "!= -> =="},
		token.LSS:  {token.LEQ, "< -> <="},
		token.LEQ:  {token.LSS, "<= -> <"},
		token.GTR:  {token.GEQ, "> -> >="},
		token.GEQ:  {token.GTR, ">= -> >"},
		token.LAND: {token.LOR, "&& -> ||"},
		token.LOR:  {token.LAND, "|| -> &&"},
	}

	addBinaryPoint := func(bin *ast.BinaryExpr, line int) {
		mut, ok := binaryOpMutations[bin.Op]
		if !ok {
			return
		}
		points = append(points, mutPoint{
			line: line,
			desc: mut.desc,
			apply: func() func() {
				prev := bin.Op
				bin.Op = mut.alt
				return func() { bin.Op = prev }
			},
		})
	}

	var walkNode func(n ast.Node, inFuncBody bool)
	walkNode = func(n ast.Node, inFuncBody bool) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(cur ast.Node) bool {
			if cur == nil {
				return false
			}
			switch x := cur.(type) {
			case *ast.FuncDecl:
				if x.Body != nil {
					walkNode(x.Body, true)
				}
				return false
			case *ast.GenDecl:
				if x.Tok == token.CONST {
					return false
				}
			case *ast.KeyValueExpr:
				walkNode(x.Value, inFuncBody)
				return false
			case *ast.SelectorExpr:
				walkNode(x.X, inFuncBody)
				return false
			case *ast.BinaryExpr:
				if inFuncBody {
					pos := fset.Position(x.OpPos)
					addBinaryPoint(x, pos.Line)
				}
			case *ast.Ident:
				if inFuncBody && (x.Name == "true" || x.Name == "false") {
					pos := fset.Position(x.Pos())
					alt := "false"
					if x.Name == "false" {
						alt = "true"
					}
					points = append(points, mutPoint{
						line: pos.Line,
						desc: x.Name + " -> " + alt,
						apply: func() func() {
							prev := x.Name
							x.Name = alt
							return func() { x.Name = prev }
						},
					})
				}
			}
			return true
		})
	}
	walkNode(file, false)

	var out []mutantSpec
	for _, pt := range points {
		restore := pt.apply()
		var buf bytes.Buffer
		ferr := format.Node(&buf, fset, file)
		restore()
		if ferr != nil {
			return nil, ferr
		}
		out = append(out, mutantSpec{
			target:   tgt,
			index:    len(out),
			line:     pt.line,
			desc:     pt.desc,
			mutated:  append([]byte(nil), buf.Bytes()...),
			original: origBytes,
		})
	}
	return out, nil
}

func copyWorkspace(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == ".githooks" || base == "vendor" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o750)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		target := filepath.Join(dst, rel)
		raw, err := os.ReadFile(p) //nolint:gosec // copy workspace files cleanly into isolated mutation worker dir (2026-12-10)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600) //nolint:gosec // temp workspace file copy (2026-12-10)
	})
}

func resolveGoCache() string {
	cmd := exec.CommandContext(context.Background(), "go", "env", "GOCACHE")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func runGoTest(dir string, tgt mutTarget, cacheDir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	args := []string{"test", "-count=1", "-failfast"}
	if cacheDir != "" {
		// Vet the baseline; diagnostics alone must not count as a killed mutant.
		args = append(args, "-vet=off")
	}
	if tgt.RunRegex != "" {
		args = append(args, "-run", tgt.RunRegex)
	}
	args = append(args, tgt.Pkg)

	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // mutation tester runs targeted go test inside temp copy (2026-12-10)
	cmd.Dir = dir
	env := append(os.Environ(), "GOMAXPROCS=1")
	if cacheDir != "" {
		env = append(env, "GOCACHE="+cacheDir)
	}
	cmd.Env = env
	return cmd.Run()
}

// Reindex helper guarantees dense mutant index order across multiple target files.
func reindexMutants(specs []mutantSpec) []mutantSpec {
	sort.SliceStable(specs, func(i, j int) bool {
		if specs[i].target.File != specs[j].target.File {
			return specs[i].target.File < specs[j].target.File
		}
		return specs[i].index < specs[j].index
	})
	for i := range specs {
		specs[i].index = i
	}
	return specs
}
