// Command mutate performs AST-based semantic mutation testing over Go source files.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	mutantTestTimeout     = 45 * time.Second
	mutantBuildTimeout    = 45 * time.Second
	mutantBaselineTimeout = 90 * time.Second
)

var mutRunSeq atomic.Uint64

type mutTarget struct {
	File     string
	Pkg      string
	RunRegex string
}

type mutantSpec struct {
	target    mutTarget
	targetIdx int
	index     int
	localID   int
	line      int
	desc      string
	mutated   []byte
	original  []byte
	startOff  int
	endOff    int
	kind      string // "binary" or "bool"
	op        token.Token
	altOp     token.Token
	lhsStart  int
	lhsEnd    int
	rhsStart  int
	rhsEnd    int
	boolValue bool
}

type targetMutantSet struct {
	target      mutTarget
	pkgName     string
	original    []byte
	mutants     []mutantSpec
	schemataSrc []byte
}

type mutantResult struct {
	spec   mutantSpec
	killed bool
	errMsg string
}

type executionReport struct {
	Results         []mutantResult
	SchemataTargets int
	FallbackTargets int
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
			RunRegex: "TestEvaluateDiffScopeContracts|TestEvaluatePublishWindow|TestPropertyGateScopeDominanceAndWindowNextOpen",
		},
		mutTarget{
			File:     "internal/control/queue.go",
			Pkg:      "./internal/control",
			RunRegex: "TestPriorityQueueCraftPreemptsChoreAndLabels|TestDeterministicSimulationControlReplay",
		},
		mutTarget{
			File:     "internal/control/metrics.go",
			Pkg:      "./internal/control",
			RunRegex: "TestM9OIDCRBACEnforcementMetricsAndPublicationReceipts|TestMetrics",
		},
		mutTarget{
			File:     "internal/proxy/mcp_proxy.go",
			Pkg:      "./internal/proxy",
			RunRegex: "TestCheckRepoMCPBlocked|TestMCPProxy",
		},
		mutTarget{
			File:     "internal/proxy/forwarder.go",
			Pkg:      "./internal/proxy",
			RunRegex: "TestForwarder|TestProxyAbortedSSEStreamDoesNotFlushHeldSecretPrefix|TestHardeningAllowlistYAMLConfigSpendCapsAuditAndSemaphore/guarded_unix_forwarder",
		},
		mutTarget{
			File:     "internal/auth/oidc.go",
			Pkg:      "./internal/auth",
			RunRegex: "TestOIDC|TestGitHubUserTokenOnRefreshAndHangingIdPCooldown",
		},
		mutTarget{
			File:     "internal/bench/scorer.go",
			Pkg:      "./internal/bench",
			RunRegex: "TestCommandScorerFailClosedContracts|TestVerifyScorerContracts|TestReplayABIsolationThreeWayScorersAndGates|TestReplaySubdirUntrackedSymlinkAndDeferredGates",
		},
		mutTarget{
			File:     "internal/domain/publication.go",
			Pkg:      "./internal/domain",
			RunRegex: "TestPublication",
		},
		mutTarget{
			File:     "internal/store/receipt_sync.go",
			Pkg:      "./internal/store",
			RunRegex: "TestRecordPublicationReceipt|TestPublicationClockSkewLockAndPacingIsolation",
		},
	)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(args []string) int {
	return runContext(context.Background(), args)
}

func runContext(ctx context.Context, args []string) int {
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

	report, err := ExecuteTargetsReport(ctx, absRoot, targets, *workers)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "mutate: %v\n", err)
		return 1
	}
	stats := report.Results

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
// concurrently. Each target file is compiled once using short-circuit-preserving mutant
// schemata (OAP_MUTANT_ID) so mutants execute directly against the precompiled test binary;
// if schemata compilation fails for any target, ExecuteTargets transparently falls back
// to per-mutant AST compilation for that target.
func ExecuteTargets(root string, targets []mutTarget, workerCount int) ([]mutantResult, error) {
	report, err := ExecuteTargetsReport(context.Background(), root, targets, workerCount)
	if err != nil {
		return nil, err
	}
	return report.Results, nil
}

// ExecuteTargetsReport executes semantic AST mutants with parent context cancellation and
// returns both per-mutant results and schemata/fallback target counts.
func ExecuteTargetsReport(ctx context.Context, root string, targets []mutTarget, workerCount int) (executionReport, error) {
	if workerCount < 1 {
		workerCount = 1
	}

	// Verify baseline passes before running mutants so broken baseline tests never look like kills.
	for _, tgt := range targets {
		if ctx.Err() != nil {
			return executionReport{}, ctx.Err()
		}
		if out, err := runGoTest(ctx, root, tgt, ""); err != nil {
			return executionReport{}, fmt.Errorf("baseline test failed for %s (%s): %w\n%s", tgt.File, tgt.Pkg, err, strings.TrimSpace(string(out)))
		}
	}

	var (
		targetSets []targetMutantSet
		allMutants []mutantSpec
	)
	for ti, tgt := range targets {
		set, err := collectTargetMutants(filepath.Join(root, tgt.File), tgt, ti)
		if err != nil {
			return executionReport{}, err
		}
		targetSets = append(targetSets, set)
		allMutants = append(allMutants, set.mutants...)
	}
	if len(allMutants) == 0 {
		return executionReport{}, fmt.Errorf("zero mutants generated for targets")
	}
	allMutants = reindexMutants(allMutants)
	type slotKey struct {
		targetIdx int
		localID   int
	}
	idxByTargetLocal := make(map[slotKey]int, len(allMutants))
	for _, m := range allMutants {
		idxByTargetLocal[slotKey{targetIdx: m.targetIdx, localID: m.localID}] = m.index
	}
	for ti := range targetSets {
		for mi := range targetSets[ti].mutants {
			k := slotKey{targetIdx: targetSets[ti].mutants[mi].targetIdx, localID: targetSets[ti].mutants[mi].localID}
			targetSets[ti].mutants[mi].index = idxByTargetLocal[k]
		}
	}

	// Own all temporary schemata and fallback workspaces under one root directory so
	// signal cancellation or worker errors clean up every copied repo and test binary.
	sessionDir, err := os.MkdirTemp("", "oap-mut-session-")
	if err != nil {
		return executionReport{}, err
	}
	defer func() { _ = os.RemoveAll(sessionDir) }()

	cacheDir := resolveGoCache()
	results := make([]mutantResult, len(allMutants))
	var fallbackMutants []mutantSpec

	type schemataJob struct {
		spec   mutantSpec
		bin    string
		pkgDir string
	}
	var schemataJobs []schemataJob

	// Compile one schemata-instrumented test binary per target in parallel.
	type compileOut struct {
		set    targetMutantSet
		bin    string
		pkgDir string
		ok     bool
	}
	compileSlots := make([]compileOut, len(targetSets))
	compileWorkers := minWorkers(workerCount, len(targetSets))
	compileIdxCh := make(chan int, len(targetSets))
	for i := range targetSets {
		compileIdxCh <- i
	}
	close(compileIdxCh)

	var compileWg sync.WaitGroup
	for range compileWorkers {
		compileWg.Add(1)
		go func() {
			defer compileWg.Done()
			for ti := range compileIdxCh {
				if ctx.Err() != nil {
					return
				}
				set := targetSets[ti]
				if len(set.mutants) == 0 || len(set.schemataSrc) == 0 {
					compileSlots[ti] = compileOut{set: set}
					continue
				}
				bin, pkgDir, ok := compileSchemataTarget(ctx, sessionDir, root, set, cacheDir)
				compileSlots[ti] = compileOut{set: set, bin: bin, pkgDir: pkgDir, ok: ok}
			}
		}()
	}
	compileWg.Wait()
	if ctx.Err() != nil {
		return executionReport{}, ctx.Err()
	}

	report := executionReport{Results: results}
	var fallbackTargetSets []targetMutantSet
	for _, co := range compileSlots {
		if co.ok {
			report.SchemataTargets++
			for _, m := range co.set.mutants {
				schemataJobs = append(schemataJobs, schemataJob{spec: m, bin: co.bin, pkgDir: co.pkgDir})
			}
		} else {
			report.FallbackTargets++
			fallbackTargetSets = append(fallbackTargetSets, co.set)
			fallbackMutants = append(fallbackMutants, co.set.mutants...)
		}
	}

	if len(schemataJobs) > 0 {
		w := minWorkers(workerCount, len(schemataJobs))
		jobCh := make(chan schemataJob, len(schemataJobs))
		for _, j := range schemataJobs {
			jobCh <- j
		}
		close(jobCh)
		errCh := make(chan error, len(schemataJobs))
		var wg sync.WaitGroup
		for range w {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					if ctx.Err() != nil {
						return
					}
					runCtx, cancel := context.WithTimeout(ctx, mutantTestTimeout)
					out, testErr := runTestBinary(runCtx, j.bin, j.pkgDir, j.spec.target.RunRegex, j.spec.localID)
					killed, infraErr := classifyTestOutcome(runCtx, ctx, testErr, out)
					cancel()
					if infraErr != nil {
						errCh <- fmt.Errorf("schemata mutant %s:%d (%s): %w", j.spec.target.File, j.spec.line, j.spec.desc, infraErr)
						return
					}
					res := mutantResult{
						spec:   j.spec,
						killed: killed,
					}
					if testErr != nil {
						res.errMsg = testErr.Error()
					}
					results[j.spec.index] = res
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for infraErr := range errCh {
			if infraErr != nil {
				return executionReport{}, infraErr
			}
		}
		if ctx.Err() != nil {
			return executionReport{}, ctx.Err()
		}
	}

	if len(fallbackMutants) > 0 {
		// Validate that every fallback target's unmutated compiled test binary passes under
		// the exact same mutantTestTimeout before attributing any fallback failure to a mutant.
		baseWsDir, err := os.MkdirTemp(sessionDir, "fb-base-")
		if err != nil {
			return executionReport{}, err
		}
		if err := copyWorkspace(root, baseWsDir); err != nil {
			return executionReport{}, err
		}
		baseBin := filepath.Join(baseWsDir, "fb-base.test")
		for _, set := range fallbackTargetSets {
			if ctx.Err() != nil {
				return executionReport{}, ctx.Err()
			}
			buildOut, buildErr := compileTestBinary(ctx, baseWsDir, set.target.Pkg, baseBin, cacheDir)
			if buildErr != nil {
				return executionReport{}, fmt.Errorf("fallback baseline compile failed for %s (%s): %w\n%s", set.target.File, set.target.Pkg, buildErr, strings.TrimSpace(string(buildOut)))
			}
			pkgDir, dirErr := resolveTestPkgDir(ctx, baseWsDir, set.target.Pkg, cacheDir)
			if dirErr != nil {
				return executionReport{}, fmt.Errorf("fallback baseline pkg dir failed for %s (%s): %w", set.target.File, set.target.Pkg, dirErr)
			}
			baseCtx, baseCancel := context.WithTimeout(ctx, mutantTestTimeout)
			out, baseErr := runTestBinary(baseCtx, baseBin, pkgDir, set.target.RunRegex, 0)
			baseCancel()
			_ = os.Remove(baseBin)
			if baseErr != nil {
				return executionReport{}, fmt.Errorf("fallback baseline test failed for %s (%s): %w\n%s", set.target.File, set.target.Pkg, baseErr, strings.TrimSpace(string(out)))
			}
		}

		w := minWorkers(workerCount, len(fallbackMutants))
		jobs := make(chan mutantSpec, len(fallbackMutants))
		for _, m := range fallbackMutants {
			jobs <- m
		}
		close(jobs)

		errCh := make(chan error, len(fallbackMutants)+w)
		var wg sync.WaitGroup
		for range w {
			wg.Add(1)
			go func() {
				defer wg.Done()
				wsDir, err := os.MkdirTemp(sessionDir, "fb-")
				if err != nil {
					errCh <- err
					return
				}
				if err := copyWorkspace(root, wsDir); err != nil {
					errCh <- err
					return
				}

				binPath := filepath.Join(wsDir, "fb.test")
				for m := range jobs {
					if ctx.Err() != nil {
						return
					}
					targetPath := filepath.Join(wsDir, m.target.File)
					if err := os.WriteFile(targetPath, m.mutated, 0o600); err != nil { //nolint:gosec // mutation worker overwrites target copy inside temp dir (2026-12-10)
						errCh <- err
						return
					}
					buildOut, buildErr := compileTestBinary(ctx, wsDir, m.target.Pkg, binPath, cacheDir)
					if buildErr != nil {
						_ = os.WriteFile(targetPath, m.original, 0o600) //nolint:gosec // restore original bytes before exiting on compile error (2026-12-22)
						errCh <- fmt.Errorf("fallback compile failed for %s:%d (%s): %w\n%s", m.target.File, m.line, m.desc, buildErr, strings.TrimSpace(string(buildOut)))
						return
					}
					pkgDir, dirErr := resolveTestPkgDir(ctx, wsDir, m.target.Pkg, cacheDir)
					if dirErr != nil {
						_ = os.Remove(binPath)
						_ = os.WriteFile(targetPath, m.original, 0o600) //nolint:gosec // restore original bytes on pkg dir resolve error (2026-12-22)
						errCh <- fmt.Errorf("fallback pkg dir failed for %s (%s): %w", m.target.File, m.target.Pkg, dirErr)
						return
					}
					runCtx, cancel := context.WithTimeout(ctx, mutantTestTimeout)
					out, testErr := runTestBinary(runCtx, binPath, pkgDir, m.target.RunRegex, 0)
					killed, infraErr := classifyTestOutcome(runCtx, ctx, testErr, out)
					cancel()
					_ = os.Remove(binPath)
					_ = os.WriteFile(targetPath, m.original, 0o600) //nolint:gosec // restore original bytes before next mutant (2026-12-10)
					if infraErr != nil {
						errCh <- fmt.Errorf("fallback mutant %s:%d (%s): %w", m.target.File, m.line, m.desc, infraErr)
						return
					}

					res := mutantResult{
						spec:   m,
						killed: killed,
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
				return executionReport{}, err
			}
		}
		if ctx.Err() != nil {
			return executionReport{}, ctx.Err()
		}
	}

	return report, nil
}

// classifyTestOutcome distinguishes real mutant-induced test failures (assertion failures,
// runtime panics, and per-mutant timeouts) from execution/infrastructure errors (binary
// failed to start, OOM/signal kills, flag/build failures) so infra failures never inflate
// the mutation kill score.
func classifyTestOutcome(runCtx, parentCtx context.Context, runErr error, output []byte) (killed bool, infraErr error) {
	if parentCtx != nil && parentCtx.Err() != nil {
		return false, parentCtx.Err()
	}
	if runErr == nil {
		return false, nil
	}
	if runCtx != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return true, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		return false, fmt.Errorf("test process failed to execute: %w", runErr)
	}
	code := exitErr.ExitCode()
	if bytes.Contains(output, []byte("[build failed]")) ||
		bytes.Contains(output, []byte("[setup failed]")) ||
		bytes.Contains(output, []byte("signal: ")) ||
		bytes.Contains(output, []byte("fork/exec ")) ||
		bytes.Contains(output, []byte("failed building ")) ||
		bytes.Contains(output, []byte("no space left on device")) ||
		bytes.Contains(output, []byte("too many open files")) ||
		bytes.Contains(output, []byte("read-only file system")) ||
		bytes.HasPrefix(output, []byte("go: ")) ||
		bytes.Contains(output, []byte("\ngo: ")) ||
		bytes.Contains(output, []byte(": go: ")) {
		return false, fmt.Errorf("unexpected test runner failure (exit %d): %s", code, strings.TrimSpace(string(output)))
	}
	hasTestFailure := bytes.Contains(output, []byte("--- FAIL:")) || bytes.Contains(output, []byte("panic:"))
	if (code == 1 || code == 2) && hasTestFailure {
		return true, nil
	}
	if code == 2 && isMutantFatalRuntimeError(output) {
		return true, nil
	}
	return false, fmt.Errorf("unexpected test runner failure (exit %d): %s", code, strings.TrimSpace(string(output)))
}

// isMutantFatalRuntimeError matches specific Go runtime fatal errors that a semantic
// mutation can legitimately provoke (infinite recursion, mutex unlock bug, concurrent map
// mutation, deadlock) while excluding resource/OOM failures such as out-of-memory errors.
func isMutantFatalRuntimeError(output []byte) bool {
	for _, marker := range [][]byte{
		[]byte("fatal error: stack overflow"),
		[]byte("fatal error: sync: unlock of unlocked mutex"),
		[]byte("fatal error: sync: RUnlock of unlocked RWMutex"),
		[]byte("fatal error: concurrent map writes"),
		[]byte("fatal error: concurrent map read and map write"),
		[]byte("fatal error: concurrent map iteration and map write"),
		[]byte("fatal error: all goroutines are asleep - deadlock!"),
	} {
		if bytes.Contains(output, marker) {
			return true
		}
	}
	return false
}

func setProcessGroup(cmd *exec.Cmd, runTag string) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		killProcessTree(cmd.Process.Pid, runTag)
		return nil
	}
}

// killProcessTree terminates rootPID, its process group, all transitive descendants,
// and (when runTag is non-empty) any surviving reparented processes carrying the unique
// OAP_MUT_RUN_ID=<runTag> environment marker across separate sessions/process groups.
func killProcessTree(rootPID int, runTag string) {
	if rootPID <= 0 && runTag == "" {
		return
	}
	envNeedle := []byte(nil)
	if runTag != "" {
		envNeedle = []byte("OAP_MUT_RUN_ID=" + runTag + "\x00")
	}
	selfPID := os.Getpid()
	children := make(map[int][]int)
	pgids := make(map[int]int)
	var taggedPIDs []int
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 0 || pid == selfPID {
				continue
			}
			raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat")) //nolint:gosec // reads /proc/<pid>/stat to reap full mutation child process tree (2026-12-22)
			if err != nil {
				continue
			}
			rparen := bytes.LastIndexByte(raw, ')')
			if rparen < 0 || rparen+2 >= len(raw) {
				continue
			}
			fields := strings.Fields(string(raw[rparen+2:]))
			if len(fields) < 3 {
				continue
			}
			ppid, err1 := strconv.Atoi(fields[1])
			pgrp, err2 := strconv.Atoi(fields[2])
			if err1 == nil && ppid > 0 {
				children[ppid] = append(children[ppid], pid)
			}
			if err2 == nil && pgrp > 0 {
				pgids[pid] = pgrp
			}
			if len(envNeedle) > 0 {
				envRaw, eerr := os.ReadFile(filepath.Join("/proc", e.Name(), "environ")) //nolint:gosec // matches per-run mutation env marker to reap reparented separate-session children (2026-12-22)
				if eerr == nil && (bytes.HasPrefix(envRaw, envNeedle) || bytes.Contains(envRaw, append([]byte{0}, envNeedle...))) {
					taggedPIDs = append(taggedPIDs, pid)
				}
			}
		}
	}

	seenPID := make(map[int]bool)
	var queue []int
	targetPGIDs := make(map[int]bool)
	addRoot := func(p int) {
		if p <= 0 || p == selfPID || seenPID[p] {
			return
		}
		seenPID[p] = true
		queue = append(queue, p)
		targetPGIDs[p] = true
		if pgrp, ok := pgids[p]; ok && pgrp > 0 {
			targetPGIDs[pgrp] = true
		}
	}
	addRoot(rootPID)
	for _, p := range taggedPIDs {
		addRoot(p)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range children[cur] {
			if !seenPID[ch] && ch != selfPID {
				seenPID[ch] = true
				queue = append(queue, ch)
				if pgrp, ok := pgids[ch]; ok && pgrp > 0 {
					targetPGIDs[pgrp] = true
				}
			}
		}
	}
	for pgid := range targetPGIDs {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
	for pid := range seenPID {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

func resolveTestPkgDir(ctx context.Context, wsDir, pkg, cacheDir string) (string, error) {
	if pkg == "." || strings.HasPrefix(pkg, "./") || strings.HasPrefix(pkg, "../") {
		cand := filepath.Join(wsDir, filepath.FromSlash(pkg))
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand, nil
		}
	}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(listCtx, "go", "list", "-f", "{{.Dir}}", pkg) //nolint:gosec // resolves Go package dir inside isolated mutation temp workspace (2026-12-22)
	setProcessGroup(cmd, "")
	cmd.Dir = wsDir
	env := append(os.Environ(), "GOMAXPROCS=1")
	if cacheDir != "" {
		env = append(env, "GOCACHE="+cacheDir)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go list %s: %w: %s", pkg, err, strings.TrimSpace(string(out)))
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		return "", fmt.Errorf("go list %s returned empty directory", pkg)
	}
	return dir, nil
}

func compileTestBinary(ctx context.Context, wsDir, pkg, binPath, cacheDir string) ([]byte, error) {
	buildCtx, cancel := context.WithTimeout(ctx, mutantBuildTimeout)
	defer cancel()
	cmd := exec.CommandContext(buildCtx, "go", "test", "-c", "-vet=off", "-o", binPath, pkg) //nolint:gosec // compiles isolated mutation test binary inside temp workspace (2026-12-22)
	setProcessGroup(cmd, "")
	cmd.Dir = wsDir
	env := append(os.Environ(), "GOMAXPROCS=1")
	if cacheDir != "" {
		env = append(env, "GOCACHE="+cacheDir)
	}
	cmd.Env = env
	return cmd.CombinedOutput()
}

func compileSchemataTarget(ctx context.Context, sessionDir, root string, set targetMutantSet, cacheDir string) (binPath, pkgDir string, ok bool) {
	wsDir, err := os.MkdirTemp(sessionDir, "sch-")
	if err != nil {
		return "", "", false
	}
	if err := copyWorkspace(root, wsDir); err != nil {
		return "", "", false
	}
	targetPath := filepath.Join(wsDir, set.target.File)
	if err := os.WriteFile(targetPath, set.schemataSrc, 0o600); err != nil { //nolint:gosec // writes schemata-instrumented copy into isolated temp workspace (2026-12-22)
		return "", "", false
	}
	helperPath := filepath.Join(filepath.Dir(targetPath), "aaa_oap_mut_schemata_gen.go")
	helperSrc := fmt.Sprintf(`package %s

import (
	"os"
	"strconv"
)

var oapMutActiveID = oapMutReadID()

func oapMutReadID() int {
	raw := os.Getenv("OAP_MUTANT_ID")
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}
	return n
}

func oapMutBool(id int, v bool) bool {
	if oapMutActiveID == id {
		return !v
	}
	return v
}
`, set.pkgName)
	if err := os.WriteFile(helperPath, []byte(helperSrc), 0o600); err != nil { //nolint:gosec // writes schemata helper into isolated temp workspace (2026-12-22)
		return "", "", false
	}

	binPath = filepath.Join(wsDir, "mut.test")
	if _, err := compileTestBinary(ctx, wsDir, set.target.Pkg, binPath, cacheDir); err != nil {
		return "", "", false
	}
	pkgDir, err = resolveTestPkgDir(ctx, wsDir, set.target.Pkg, cacheDir)
	if err != nil {
		return "", "", false
	}
	// Confirm unmutated schemata baseline passes before trusting mutant kills.
	baseCtx, baseCancel := context.WithTimeout(ctx, mutantTestTimeout)
	defer baseCancel()
	if _, err := runTestBinary(baseCtx, binPath, pkgDir, set.target.RunRegex, 0); err != nil {
		return "", "", false
	}
	return binPath, pkgDir, true
}

func runTestBinary(ctx context.Context, binPath, pkgDir, runRegex string, mutantID int) ([]byte, error) {
	// Keep -test.timeout longer than mutantTestTimeout so ctx timeout fires first and
	// triggers full process-tree SIGKILL via killProcessTree (including reparented
	// separate-session descendants carrying OAP_MUT_RUN_ID).
	runTag := fmt.Sprintf("%d-%d", os.Getpid(), mutRunSeq.Add(1))
	args := []string{"-test.failfast", "-test.count=1", "-test.timeout=50s"}
	if runRegex != "" {
		args = append(args, "-test.run", runRegex)
	}
	cmd := exec.CommandContext(ctx, binPath, args...) //nolint:gosec // executes precompiled mutation test binary in temp workspace (2026-12-22)
	setProcessGroup(cmd, runTag)
	cmd.Dir = pkgDir
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1", "OAP_MUTANT_ID="+strconv.Itoa(mutantID), "OAP_MUT_RUN_ID="+runTag)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	waitErr := cmd.Wait()
	killProcessTree(pid, runTag)
	return out.Bytes(), waitErr
}

func collectTargetMutants(filePath string, tgt mutTarget, targetIdx int) (targetMutantSet, error) {
	origBytes, err := os.ReadFile(filePath) //nolint:gosec // reads source file inside repo root for AST mutation (2026-12-10)
	if err != nil {
		return targetMutantSet{}, err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, origBytes, parser.ParseComments)
	if err != nil {
		return targetMutantSet{}, err
	}
	tfile := fset.File(file.Pos())

	type mutPoint struct {
		line      int
		desc      string
		startOff  int
		endOff    int
		kind      string
		op        token.Token
		altOp     token.Token
		lhsStart  int
		lhsEnd    int
		rhsStart  int
		rhsEnd    int
		boolValue bool
		apply     func() (restore func())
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
		origOp := bin.Op
		points = append(points, mutPoint{
			line:     line,
			desc:     mut.desc,
			startOff: tfile.Offset(bin.Pos()),
			endOff:   tfile.Offset(bin.End()),
			kind:     "binary",
			op:       origOp,
			altOp:    mut.alt,
			lhsStart: tfile.Offset(bin.X.Pos()),
			lhsEnd:   tfile.Offset(bin.X.End()),
			rhsStart: tfile.Offset(bin.Y.Pos()),
			rhsEnd:   tfile.Offset(bin.Y.End()),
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
						line:      pos.Line,
						desc:      x.Name + " -> " + alt,
						startOff:  tfile.Offset(x.Pos()),
						endOff:    tfile.Offset(x.End()),
						kind:      "bool",
						boolValue: x.Name == "true",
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
	for i, pt := range points {
		restore := pt.apply()
		var buf bytes.Buffer
		ferr := format.Node(&buf, fset, file)
		restore()
		if ferr != nil {
			return targetMutantSet{}, ferr
		}
		out = append(out, mutantSpec{
			target:    tgt,
			targetIdx: targetIdx,
			index:     len(out),
			localID:   i + 1,
			line:      pt.line,
			desc:      pt.desc,
			mutated:   append([]byte(nil), buf.Bytes()...),
			original:  origBytes,
			startOff:  pt.startOff,
			endOff:    pt.endOff,
			kind:      pt.kind,
			op:        pt.op,
			altOp:     pt.altOp,
			lhsStart:  pt.lhsStart,
			lhsEnd:    pt.lhsEnd,
			rhsStart:  pt.rhsStart,
			rhsEnd:    pt.rhsEnd,
			boolValue: pt.boolValue,
		})
	}
	schemataSrc := buildSchemataSource(origBytes, out)
	return targetMutantSet{
		target:      tgt,
		pkgName:     file.Name.Name,
		original:    origBytes,
		mutants:     out,
		schemataSrc: schemataSrc,
	}, nil
}

// buildSchemataSource rewrites origBytes in a single pass over nested mutation spans so every
// mutation point switches at runtime via oapMutActiveID while preserving exact short-circuit
// evaluation for &&/|| and linear O(N) output size.
func buildSchemataSource(origBytes []byte, mutants []mutantSpec) []byte {
	if len(mutants) == 0 {
		return nil
	}
	// Sort outer spans before inner spans (start ascending, end descending).
	ordered := append([]mutantSpec(nil), mutants...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].startOff != ordered[j].startOff {
			return ordered[i].startOff < ordered[j].startOff
		}
		return ordered[i].endOff > ordered[j].endOff
	})

	var renderRange func(start, end int, pool []mutantSpec) string
	var renderMutant func(m mutantSpec, nested []mutantSpec) string

	renderRange = func(start, end int, pool []mutantSpec) string {
		var sb strings.Builder
		cur := start
		for i := 0; i < len(pool); {
			m := pool[i]
			if m.startOff < cur || m.endOff > end {
				i++
				continue
			}
			sb.Write(origBytes[cur:m.startOff])
			j := i + 1
			for j < len(pool) && pool[j].startOff < m.endOff {
				j++
			}
			sb.WriteString(renderMutant(m, pool[i+1:j]))
			cur = m.endOff
			i = j
		}
		sb.Write(origBytes[cur:end])
		return sb.String()
	}

	renderMutant = func(m mutantSpec, nested []mutantSpec) string {
		if m.kind == "bool" {
			return fmt.Sprintf("oapMutBool(%d, %t)", m.localID, m.boolValue)
		}
		lhs := renderRange(m.lhsStart, m.lhsEnd, nested)
		rhs := renderRange(m.rhsStart, m.rhsEnd, nested)
		if m.op == token.EQL || m.op == token.NEQ {
			return fmt.Sprintf("oapMutBool(%d, (%s) %s (%s))", m.localID, lhs, m.op.String(), rhs)
		}
		if m.op == token.LAND {
			return fmt.Sprintf("func() bool { _ml := (%s); if _ml == (oapMutActiveID == %d) { return _ml }; return (%s) }()", lhs, m.localID, rhs)
		}
		if m.op == token.LOR {
			return fmt.Sprintf("func() bool { _ml := (%s); if _ml != (oapMutActiveID == %d) { return _ml }; return (%s) }()", lhs, m.localID, rhs)
		}
		return fmt.Sprintf("func() bool { if oapMutActiveID == %d { return (%s) %s (%s) }; return (%s) %s (%s) }()",
			m.localID, lhs, m.altOp.String(), rhs, lhs, m.op.String(), rhs)
	}

	return []byte(renderRange(0, len(origBytes), ordered))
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
			if base == ".git" || base == ".githooks" || base == "vendor" || base == "node_modules" || base == "target" || base == "test-results" || base == "playwright-report" {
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

func runGoTest(parentCtx context.Context, dir string, tgt mutTarget, cacheDir string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parentCtx, mutantBaselineTimeout)
	defer cancel()

	runTag := fmt.Sprintf("%d-%d", os.Getpid(), mutRunSeq.Add(1))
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
	setProcessGroup(cmd, runTag)
	cmd.Dir = dir
	env := append(os.Environ(), "OAP_MUT_RUN_ID="+runTag)
	if cacheDir != "" {
		env = append(env, "GOCACHE="+cacheDir)
	}
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	waitErr := cmd.Wait()
	killProcessTree(pid, runTag)
	return out.Bytes(), waitErr
}

// Reindex helper guarantees dense mutant index order across multiple targets, including
// repeated --target entries for the same file with distinct test filters.
func reindexMutants(specs []mutantSpec) []mutantSpec {
	sort.SliceStable(specs, func(i, j int) bool {
		if specs[i].targetIdx != specs[j].targetIdx {
			return specs[i].targetIdx < specs[j].targetIdx
		}
		return specs[i].localID < specs[j].localID
	})
	for i := range specs {
		specs[i].index = i
	}
	return specs
}
