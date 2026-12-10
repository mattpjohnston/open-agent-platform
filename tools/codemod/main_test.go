package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodemodErrorsIsAndMathRand(t *testing.T) {
	root := t.TempDir()
	sample := filepath.Join(root, "sample.go")
	orig := `package sample

import (
	"math/rand"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func check(err error) bool {
	_ = rand.Intn(3)
	if err == security.ErrCanaryLeak || security.ErrSecretDetected != err {
		return true
	}
	return err == nil
}
`
	if err := os.WriteFile(sample, []byte(orig), 0o600); err != nil {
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

	updatedRaw, err := os.ReadFile(sample) //nolint:gosec // test fixture file in temp dir (2026-12-10)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(updatedRaw)
	for _, want := range []string{
		`"errors"`,
		`"math/rand/v2"`,
		`errors.Is(err, security.ErrCanaryLeak)`,
		`!errors.Is(err, security.ErrSecretDetected)`,
		`return err == nil`,
	} {
		if !strings.Contains(updated, want) {
			t.Fatalf("expected %q in rewritten output:\n%s", want, updated)
		}
	}

	// Idempotent after apply: --check must pass cleanly.
	if code := run([]string{"--root", root, "--check"}); code != 0 {
		t.Fatalf("expected --check to pass after apply, got %d", code)
	}
}
