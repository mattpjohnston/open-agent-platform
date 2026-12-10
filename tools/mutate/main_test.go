package main

import (
	"os"
	"path/filepath"
	"testing"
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
