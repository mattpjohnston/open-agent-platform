package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMutateEngineKillsStrongSuiteAndDetectsWeakSuite(t *testing.T) {
	writePkg := func(t *testing.T, testCode string) string {
		t.Helper()
		root := t.TempDir()
		files := map[string]string{
			"go.mod": "module example.com/mutprobe\n\ngo 1.27\n",
			"pkg/clamp.go": `package pkg

func IsPositive(n int) bool {
	if n > 0 && n < 100 {
		return true
	}
	return false
}
`,
			"pkg/clamp_test.go": testCode,
		}
		for rel, content := range files {
			full := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	strongRoot := writePkg(t, `package pkg

import "testing"

func TestIsPositive(t *testing.T) {
	if IsPositive(0) || IsPositive(-1) || IsPositive(100) || IsPositive(101) {
		t.Fatal("boundary failed")
	}
	if !IsPositive(1) || !IsPositive(99) {
		t.Fatal("interior failed")
	}
}
`)
	if code := run([]string{"--root", strongRoot, "--target", "pkg/clamp.go:./pkg", "--min-score", "100"}); code != 0 {
		t.Fatalf("expected strong test suite to achieve 100%% kill rate, exited %d", code)
	}

	weakRoot := writePkg(t, `package pkg

import "testing"

func TestIsPositiveWeak(t *testing.T) {
	if !IsPositive(50) {
		t.Fatal("only tested 50")
	}
}
`)
	if code := run([]string{"--root", weakRoot, "--target", "pkg/clamp.go:./pkg", "--min-score", "100"}); code == 0 {
		t.Fatal("expected weak test suite without boundary checks to fail 100% mutation gate")
	}
}

func TestMutateSchemataPreservesShortCircuitAndNestedLogic(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/mutsc\n\ngo 1.27\n",
		"pkg/guard.go": `package pkg

type Box struct{ Val int }

func SafeClassify(b *Box, target int) int {
	if b != nil && b.Val == target {
		return 2
	}
	if b == nil || b.Val < 0 {
		return -1
	}
	if b.Val > 0 {
		return 1
	}
	return 0
}
`,
		"pkg/guard_test.go": `package pkg

import "testing"

func TestSafeClassify(t *testing.T) {
	if SafeClassify(nil, 5) != -1 {
		t.Fatal("nil box must return -1 without panicking")
	}
	if SafeClassify(&Box{Val: 5}, 5) != 2 {
		t.Fatal("matching box must return 2")
	}
	if SafeClassify(&Box{Val: -1}, 5) != -1 {
		t.Fatal("negative box must return -1")
	}
	if SafeClassify(&Box{Val: 0}, 5) != 0 {
		t.Fatal("zero box must return 0")
	}
	if SafeClassify(&Box{Val: 1}, 5) != 1 {
		t.Fatal("positive non-matching box must return 1")
	}
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := ExecuteTargetsReport(context.Background(), root, []mutTarget{
		{File: "pkg/guard.go", Pkg: "./pkg"},
	}, 2)
	if err != nil {
		t.Fatalf("ExecuteTargetsReport failed: %v", err)
	}
	if report.SchemataTargets != 1 || report.FallbackTargets != 0 {
		t.Fatalf("expected schemata compilation to run without fallback, got schemata=%d fallback=%d", report.SchemataTargets, report.FallbackTargets)
	}
	if len(report.Results) == 0 {
		t.Fatal("expected generated mutants")
	}
	for _, r := range report.Results {
		if !r.killed {
			t.Fatalf("expected all schemata mutants killed, survived %s:%d (%s)", r.spec.target.File, r.spec.line, r.spec.desc)
		}
	}
}

func TestMutateRepeatedTargetFileDoesNotCollide(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/mutdup\n\ngo 1.27\n",
		"pkg/two.go": `package pkg

func CheckA(n int) bool { return n > 0 }
func CheckB(n int) bool { return n < 10 }
`,
		"pkg/two_test.go": `package pkg

import "testing"

func TestOnlyA(t *testing.T) {
	if !CheckA(1) || CheckA(0) {
		t.Fatal("A failed")
	}
}

func TestOnlyB(t *testing.T) {
	if !CheckB(9) || CheckB(10) {
		t.Fatal("B failed")
	}
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := ExecuteTargetsReport(context.Background(), root, []mutTarget{
		{File: "pkg/two.go", Pkg: "./pkg", RunRegex: "TestOnlyA"},
		{File: "pkg/two.go", Pkg: "./pkg", RunRegex: "TestOnlyB"},
	}, 2)
	if err != nil {
		t.Fatalf("ExecuteTargetsReport repeated target failed: %v", err)
	}
	if report.SchemataTargets != 2 || report.FallbackTargets != 0 {
		t.Fatalf("expected both repeated targets to run via schemata, got schemata=%d fallback=%d", report.SchemataTargets, report.FallbackTargets)
	}
	if len(report.Results) != 4 {
		t.Fatalf("expected 4 distinct mutant results (2 per target), got %d", len(report.Results))
	}
	killed := 0
	for i, r := range report.Results {
		if r.spec.target.File == "" {
			t.Fatalf("result slot %d was never populated", i)
		}
		if r.killed {
			killed++
		}
	}
	if killed != 2 {
		t.Fatalf("expected exactly 2 kills across disjoint filters (1 per target), got %d", killed)
	}
}

func TestClassifyTestOutcomeRejectsInfraErrors(t *testing.T) {
	ctx := context.Background()

	// Process start error (missing binary) must surface as infraErr, NOT killed.
	startErr := exec.CommandContext(ctx, "/nonexistent-oap-mut-binary").Run()
	if killed, infraErr := classifyTestOutcome(ctx, ctx, startErr, nil); killed || infraErr == nil {
		t.Fatalf("expected missing binary to return infraErr (killed=false), got killed=%v err=%v", killed, infraErr)
	}

	// Non-test exit code 2 without FAIL/panic must surface as infraErr.
	badFlagErr := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 2").Run()
	if killed, infraErr := classifyTestOutcome(ctx, ctx, badFlagErr, []byte("flag provided but not defined")); killed || infraErr == nil {
		t.Fatalf("expected exit 2 without FAIL/panic to return infraErr, got killed=%v err=%v", killed, infraErr)
	}

	// Real Go test failure (exit 1 + --- FAIL:) counts as killed without infraErr.
	fail1Err := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 1").Run()
	if killed, infraErr := classifyTestOutcome(ctx, ctx, fail1Err, []byte("--- FAIL: TestFoo (0.00s)\nFAIL\n")); !killed || infraErr != nil {
		t.Fatalf("expected exit 1 with --- FAIL: to count as killed, got killed=%v err=%v", killed, infraErr)
	}

	// Build failure, signal-killed output, or helper compilation failure (even with --- FAIL:) must surface as infraErr.
	if killed, infraErr := classifyTestOutcome(ctx, ctx, fail1Err, []byte("# example.com/pkg\nFAIL\texample.com/pkg [build failed]\n")); killed || infraErr == nil {
		t.Fatalf("expected [build failed] to return infraErr, got killed=%v err=%v", killed, infraErr)
	}
	if killed, infraErr := classifyTestOutcome(ctx, ctx, fail1Err, []byte("signal: killed\nFAIL\texample.com/pkg\t0.100s\n")); killed || infraErr == nil {
		t.Fatalf("expected signal-killed test output to return infraErr, got killed=%v err=%v", killed, infraErr)
	}
	if killed, infraErr := classifyTestOutcome(ctx, ctx, fail1Err, []byte("--- FAIL: TestX (0.00s)\n    runner_test.go:64: failed building plugin helper: go: creating work dir: read-only file system\nFAIL\n")); killed || infraErr == nil {
		t.Fatalf("expected helper build failure inside t.Fatal to return infraErr, got killed=%v err=%v", killed, infraErr)
	}

	// Runtime panic in Go test (exit 2 + panic:) counts as killed without infraErr.
	if killed, infraErr := classifyTestOutcome(ctx, ctx, badFlagErr, []byte("panic: runtime error: invalid memory address\n")); !killed || infraErr != nil {
		t.Fatalf("expected exit 2 with panic: to count as killed, got killed=%v err=%v", killed, infraErr)
	}

	// Mutant-induced Go runtime fatal errors (stack overflow, deadlock, concurrent map writes)
	// count as killed, whereas OOM fatal errors must still fail as infraErr.
	if killed, infraErr := classifyTestOutcome(ctx, ctx, badFlagErr, []byte("runtime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n")); !killed || infraErr != nil {
		t.Fatalf("expected exit 2 with stack overflow fatal error to count as killed, got killed=%v err=%v", killed, infraErr)
	}
	if killed, infraErr := classifyTestOutcome(ctx, ctx, badFlagErr, []byte("fatal error: runtime: out of memory\n")); killed || infraErr == nil {
		t.Fatalf("expected exit 2 with out-of-memory fatal error to return infraErr, got killed=%v err=%v", killed, infraErr)
	}

	// Per-mutant deadline exceeded counts as killed (infinite loop mutant).
	deadCtx, deadCancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer deadCancel()
	if killed, infraErr := classifyTestOutcome(deadCtx, ctx, context.DeadlineExceeded, nil); !killed || infraErr != nil {
		t.Fatalf("expected per-mutant timeout to count as killed, got killed=%v err=%v", killed, infraErr)
	}

	// Parent cancellation (e.g. SIGINT) must surface as infraErr, NOT killed.
	parentCtx, parentCancel := context.WithCancel(ctx)
	parentCancel()
	if killed, infraErr := classifyTestOutcome(parentCtx, parentCtx, context.Canceled, nil); killed || infraErr == nil {
		t.Fatalf("expected parent cancellation to return infraErr, got killed=%v err=%v", killed, infraErr)
	}
}

func TestMutateCrossPackageTargetRunsInTestPackageDir(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/mutxpkg\n\ngo 1.27\n",
		"lib/check.go": `package lib

func Allow(n int) bool {
	return n > 0
}
`,
		"consumer/testdata/expect.txt": "ok\n",
		"consumer/consumer_test.go": `package consumer

import (
	"os"
	"testing"

	"example.com/mutxpkg/lib"
)

func TestConsumerUsesRelativeTestdata(t *testing.T) {
	raw, err := os.ReadFile("./testdata/expect.txt")
	if err != nil || string(raw) != "ok\n" {
		t.Fatalf("failed reading relative ./testdata/expect.txt: err=%v raw=%q", err, string(raw))
	}
	if !lib.Allow(1) || lib.Allow(0) {
		t.Fatal("boundary failed")
	}
}
`,
	}
	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	report, err := ExecuteTargetsReport(context.Background(), root, []mutTarget{
		{File: "lib/check.go", Pkg: "./consumer", RunRegex: "TestConsumerUsesRelativeTestdata"},
	}, 1)
	if err != nil {
		t.Fatalf("cross-package ExecuteTargetsReport failed: %v", err)
	}
	if report.SchemataTargets != 1 || report.FallbackTargets != 0 {
		t.Fatalf("expected cross-package target to run via schemata in ./consumer dir, got schemata=%d fallback=%d", report.SchemataTargets, report.FallbackTargets)
	}
	if len(report.Results) != 1 || !report.Results[0].killed {
		t.Fatalf("expected 1/1 mutant killed in cross-package test, got %+v", report.Results)
	}
}

func TestKillProcessTreeReapsSeparateProcessGroupDescendants(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	runTag := "test-reap-reparented"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Parent spawns a separate-session grandchild via setsid and exits immediately without
	// waiting, reparenting the grandchild before Wait() returns; confirm the grandchild
	// entered its own process group before asserting killProcessTree reaps it via OAP_MUT_RUN_ID.
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", `setsid sh -c 'echo $$ > "$1"; exec sleep 30' _ "$1" </dev/null >/dev/null 2>&1 &`, "_", pidFile) //nolint:gosec // test fixture spawns reparented isolated-pgid sleep to verify process-tree reaping (2026-12-22)
	setProcessGroup(cmd, runTag)
	cmd.Env = append(os.Environ(), "OAP_MUT_RUN_ID="+runTag)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Wait()

	var grandchildPID int
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		raw, err := os.ReadFile(pidFile) //nolint:gosec // reads test temp pid file (2026-12-22)
		if err == nil {
			if n, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && n > 0 {
				grandchildPID = n
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if grandchildPID <= 0 {
		t.Fatal("timed out waiting for setsid grandchild pid")
	}
	pgid, err := syscall.Getpgid(grandchildPID)
	if err != nil || pgid == pid {
		_ = syscall.Kill(grandchildPID, syscall.SIGKILL)
		t.Fatalf("expected grandchild %d to establish its own process group distinct from parent %d, got pgid=%d err=%v", grandchildPID, pid, pgid, err)
	}

	killProcessTree(pid, runTag)

	reapDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(reapDeadline) {
		if err := syscall.Kill(grandchildPID, 0); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(grandchildPID, syscall.SIGKILL)
	t.Fatalf("expected reparented separate-pgid grandchild PID %d to be terminated by killProcessTree", grandchildPID)
}

func TestDeepTargetsMatchRealFilesAndEveryRegexBranch(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	seenFiles := map[string]bool{}
	for _, mt := range deepTargets() {
		if seenFiles[mt.File] {
			t.Fatalf("duplicate deepTarget file %q", mt.File)
		}
		seenFiles[mt.File] = true
		fullPath := filepath.Join(repoRoot, filepath.FromSlash(mt.File))
		st, err := os.Stat(fullPath)
		if err != nil || st.IsDir() {
			t.Fatalf("deepTarget file %q missing or dir: %v", mt.File, err)
		}

		pkgDir := filepath.Join(repoRoot, filepath.FromSlash(strings.TrimPrefix(mt.Pkg, "./")))
		entries, err := os.ReadDir(pkgDir)
		if err != nil {
			t.Fatalf("read pkg dir %q for %q: %v", pkgDir, mt.File, err)
		}
		fset := token.NewFileSet()
		testFuncs := map[string]*ast.FuncDecl{}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), "_test.go") {
				continue
			}
			f, perr := parser.ParseFile(fset, filepath.Join(pkgDir, ent.Name()), nil, 0)
			if perr != nil {
				t.Fatalf("parse %s: %v", ent.Name(), perr)
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
					testFuncs[fn.Name.Name] = fn
				}
			}
		}
		if len(testFuncs) == 0 {
			t.Fatalf("no Test* functions found in %q for target %q", mt.Pkg, mt.File)
		}
		if _, err := regexp.Compile(mt.RunRegex); err != nil {
			t.Fatalf("invalid RunRegex %q for %q: %v", mt.RunRegex, mt.File, err)
		}
		// Verify every top-level alternation branch matches at least one real Test* function,
		// and when a /subtest pattern is present, verify a matching t.Run literal exists inside it.
		for _, branch := range strings.Split(mt.RunRegex, "|") {
			parts := strings.SplitN(branch, "/", 2)
			topRe, err := regexp.Compile(parts[0])
			if err != nil {
				t.Fatalf("invalid branch pattern %q in %q for %q: %v", parts[0], mt.RunRegex, mt.File, err)
			}
			var matchedFns []*ast.FuncDecl
			for name, fn := range testFuncs {
				if topRe.MatchString(name) {
					matchedFns = append(matchedFns, fn)
				}
			}
			if len(matchedFns) == 0 {
				t.Fatalf("deepTarget %q RunRegex branch %q matched zero Test* functions in %q", mt.File, branch, mt.Pkg)
			}
			if len(parts) == 2 {
				subRe, err := regexp.Compile(parts[1])
				if err != nil {
					t.Fatalf("invalid subtest pattern %q in %q for %q: %v", parts[1], mt.RunRegex, mt.File, err)
				}
				subMatched := false
				for _, fn := range matchedFns {
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						if subMatched {
							return false
						}
						call, ok := n.(*ast.CallExpr)
						if !ok || len(call.Args) < 2 {
							return true
						}
						sel, ok := call.Fun.(*ast.SelectorExpr)
						if !ok || sel.Sel.Name != "Run" {
							return true
						}
						lit, ok := call.Args[0].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							return true
						}
						unq, uerr := strconv.Unquote(lit.Value)
						if uerr != nil {
							return true
						}
						// Go's testing package replaces spaces with underscores in subtest names.
						norm := strings.ReplaceAll(unq, " ", "_")
						if subRe.MatchString(norm) {
							subMatched = true
							return false
						}
						return true
					})
				}
				if !subMatched {
					t.Fatalf("deepTarget %q RunRegex subtest branch %q matched zero t.Run subtests in %q", mt.File, branch, mt.Pkg)
				}
			}
		}
	}
}
