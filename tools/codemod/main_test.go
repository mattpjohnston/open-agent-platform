package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodemodErrorsIsAndMathRandCompile(t *testing.T) {
	root := t.TempDir()
	modFile := filepath.Join(root, "go.mod")
	if err := os.WriteFile(modFile, []byte("module example.com/codemodfix\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secDir := filepath.Join(root, "internal", "security")
	if err := os.MkdirAll(secDir, 0o750); err != nil {
		t.Fatal(err)
	}
	secSrc := `package security

import "errors"

var ErrCanaryLeak = errors.New("canary_leak")
var ErrSecretDetected = errors.New("secret_detected")

func isCanary(err error) bool {
	return err == ErrCanaryLeak
}
`
	if err := os.WriteFile(filepath.Join(secDir, "errors.go"), []byte(secSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	stderrorsDir := filepath.Join(root, "stderrors", "v2")
	if err := os.MkdirAll(stderrorsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stderrorsDir, "helper.go"), []byte("package stderrors\nfunc Mark() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	customErrDir := filepath.Join(root, "thirdparty", "errors")
	if err := os.MkdirAll(customErrDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customErrDir, "custom.go"), []byte("package errors\nfunc Tag() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pkgDir := filepath.Join(root, "pkg")
	if err := os.MkdirAll(pkgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	prodSrc := `package pkg

import (
	_ "errors"

	sec "example.com/codemodfix/internal/security"
	"example.com/codemodfix/stderrors/v2"
)

type box struct{ ok bool }

var pkgCheck = func(err error) bool { return err == sec.ErrCanaryLeak }(nil)

func CheckComplex(err error, ch chan struct{}) bool {
	stderrors.Mark()
	_ = pkgCheck
	if (func() box { return box{ok: err == sec.ErrCanaryLeak} }()).ok {
		return true
	}
	flags := []bool{err == sec.ErrSecretDetected}
	select {
	case <-ch:
		if err != sec.ErrCanaryLeak {
			return flags[0]
		}
	default:
	}
	return err == nil
}
`
	prodPath := filepath.Join(pkgDir, "check.go")
	if err := os.WriteFile(prodPath, []byte(prodSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	customErrCaller := `package pkg

import (
	sec "example.com/codemodfix/internal/security"
	"example.com/codemodfix/thirdparty/errors"
)

func CheckWithNonStdErrorsPkg(err error) bool {
	errors.Tag()
	return err == sec.ErrCanaryLeak
}
`
	customCallerPath := filepath.Join(pkgDir, "thirdparty_err.go")
	if err := os.WriteFile(customCallerPath, []byte(customErrCaller), 0o600); err != nil {
		t.Fatal(err)
	}

	testSrc := `package pkg

import (
	"math/rand"
	"testing"

	sec "example.com/codemodfix/internal/security"
)

func TestSampleRandAndErr(t *testing.T) {
	_ = rand.Intn(3)
	ch := make(chan struct{})
	close(ch)
	if !CheckComplex(sec.ErrSecretDetected, ch) {
		t.Fatal("expected match")
	}
	if sec.ErrCanaryLeak != nil && CheckComplex(nil, ch) {
		t.Fatal("nil unexpected")
	}
}
`
	testPath := filepath.Join(pkgDir, "check_test.go")
	if err := os.WriteFile(testPath, []byte(testSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"--list"}); code != 0 {
		t.Fatalf("expected --list exit 0, got %d", code)
	}
	if code := run([]string{"--root", root, "--check"}); code == 0 {
		t.Fatal("expected --check to fail before applying codemod")
	}
	if code := run([]string{"--root", root, "--apply"}); code != 0 {
		t.Fatalf("expected --apply exit 0, got %d", code)
	}

	secUpdated, err := os.ReadFile(filepath.Join(secDir, "errors.go")) //nolint:gosec // temp fixture path (2026-12-10)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secUpdated), "errors.Is(err, ErrCanaryLeak)") {
		t.Fatalf("expected unqualified security Err comparison rewrite, got:\n%s", string(secUpdated))
	}

	prodUpdated, err := os.ReadFile(prodPath) //nolint:gosec // temp fixture path (2026-12-10)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`stderrors1 "errors"`,
		`stderrors1.Is(err, sec.ErrCanaryLeak)`,
		`!stderrors1.Is(err, sec.ErrCanaryLeak)`,
		`stderrors1.Is(err, sec.ErrSecretDetected)`,
		`return err == nil`,
	} {
		if !strings.Contains(string(prodUpdated), want) {
			t.Fatalf("expected %q in rewritten prod file:\n%s", want, string(prodUpdated))
		}
	}

	testUpdated, err := os.ReadFile(testPath) //nolint:gosec // temp fixture path (2026-12-10)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"math/rand/v2"`, `rand.IntN(3)`} {
		if !strings.Contains(string(testUpdated), want) {
			t.Fatalf("expected %q in rewritten test file:\n%s", want, string(testUpdated))
		}
	}

	customUpdated, err := os.ReadFile(customCallerPath) //nolint:gosec // temp fixture path (2026-12-10)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(customUpdated), `stderrors "errors"`) || !strings.Contains(string(customUpdated), `stderrors.Is(err, sec.ErrCanaryLeak)`) {
		t.Fatalf("expected aliased stdlib errors import alongside non-stdlib errors pkg, got:\n%s", string(customUpdated))
	}

	// Verify the rewritten workspace actually compiles cleanly with go test.
	cmd := exec.CommandContext(context.Background(), "go", "test", "./...") //nolint:gosec // compiles temp rewritten module with go compiler (2026-12-10)
	cmd.Dir = root
	if out, cerr := cmd.CombinedOutput(); cerr != nil {
		t.Fatalf("rewritten Go code failed to compile/test: %v\n%s", cerr, string(out))
	}

	// Idempotent after apply: --check must pass cleanly.
	if code := run([]string{"--root", root, "--check"}); code != 0 {
		t.Fatalf("expected --check to pass after apply, got %d", code)
	}
}
