package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedMinimalCleanRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                       "module github.com/mattpjohnston/open-agent-platform\n\ngo 1.27\n\nrequire (\n\tgithub.com/spf13/cobra v1.10.2\n)\n",
		"AGENTS.md":                    "# Agent rules\n",
		"examples/ralph-loop/ralph.py": "#!/usr/bin/env python3\nprint('ok')\n",
		".githooks/pre-commit":         "#!/usr/bin/env bash\nexit 0\n",
		".githooks/pre-push":           "#!/usr/bin/env bash\nexit 0\n",
		"internal/domain/d.go":         "package domain\n\ntype Model struct{}\n",
		"internal/security/s.go":       "package security\n\nfunc Boundary() {}\n",
		"cmd/oap/main.go":              "package main\n\nimport (\n\t\"github.com/mattpjohnston/open-agent-platform/internal/domain\"\n\t\"github.com/mattpjohnston/open-agent-platform/internal/security\"\n)\n\nfunc main() {\n\t_ = domain.Model{}\n\tsecurity.Boundary()\n}\n",
	}
	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o600)
		if strings.HasPrefix(rel, ".githooks/") {
			mode = 0o700
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestArchCheckPassesOnRealRepo(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	violations, err := CheckRepo(repoRoot)
	if err != nil {
		t.Fatalf("CheckRepo failed: %v", err)
	}
	if len(violations) > 0 {
		t.Fatalf("unexpected archcheck violations on repo:\n%s", strings.Join(violations, "\n"))
	}
}

func TestArchCheckRejectsEveryRuleViolation(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(t *testing.T, root string)
		wantSub string
	}{
		{
			name: "domain importing os",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/domain/io.go"), []byte("package domain\nimport \"os\"\nvar _ = os.DevNull\n"), 0o600)
			},
			wantSub: "cannot import I/O stdlib package os",
		},
		{
			name: "forbidden layer import security -> store",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/bad.go"), []byte("package security\nimport \"github.com/mattpjohnston/open-agent-platform/internal/store\"\nvar _ = store.SQLiteStore{}\n"), 0o600)
			},
			wantSub: "forbidden layer dependency internal/security -> internal/store",
		},
		{
			name: "unapproved go.mod dependency",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/mattpjohnston/open-agent-platform\n\nrequire github.com/aws/aws-sdk-go v1.0.0\n"), 0o600)
			},
			wantSub: "unapproved direct dependency",
		},
		{
			name: "CGO import",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/cgo.go"), []byte("package security\nimport \"C\"\n"), 0o600)
			},
			wantSub: "CGO import",
		},
		{
			name: "dynamic interpolation in boundary error",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/err.go"), []byte("package security\nimport \"fmt\"\nfunc Fail(x string) error { return security.InvalidInputError(fmt.Sprintf(\"bad %s\", x)) }\n"), 0o600)
			},
			wantSub: "dynamic interpolation in security.InvalidInputError",
		},
		{
			name: "math/rand in production code",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/rng.go"), []byte("package security\nimport \"math/rand/v2\"\nfunc Roll() int { return rand.IntN(2) }\n"), 0o600)
			},
			wantSub: "must not import math/rand/v2",
		},
		{
			name: "os.Exit inside internal",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/exit.go"), []byte("package security\nimport \"os\"\nfunc Die() { os.Exit(1) }\n"), 0o600)
			},
			wantSub: "os.Exit forbidden outside cmd/ and tools/",
		},
		{
			name: "undated nolint directive",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/nl.go"), []byte("package security\n//nolint:gosec\nfunc Ok() {}\n"), 0o600)
			},
			wantSub: "//nolint must include both a reason comment and YYYY-MM-DD date",
		},
		{
			name: "dead exported internal function",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/domain/dead.go"), []byte("package domain\nfunc DeadHelper() {}\n"), 0o600)
			},
			wantSub: "dead exported symbol internal/domain.DeadHelper",
		},
		{
			name: "banned .mcp.json file",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, ".mcp.json"), []byte("{}"), 0o600)
			},
			wantSub: "banned .mcp.json file",
		},
		{
			name: "AGENTS.md over 100 lines",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "AGENTS.md"), []byte(strings.Repeat("rule\n", 105)), 0o600)
			},
			wantSub: "AGENTS.md has 105 lines",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := seedMinimalCleanRepo(t)
			if v, err := CheckRepo(root); err != nil || len(v) > 0 {
				t.Fatalf("clean minimal repo should pass, got err=%v v=%v", err, v)
			}
			tc.mutate(t, root)
			v, err := CheckRepo(root)
			if err != nil {
				t.Fatalf("CheckRepo error: %v", err)
			}
			joined := strings.Join(v, "\n")
			if !strings.Contains(joined, tc.wantSub) {
				t.Fatalf("expected violation containing %q, got:\n%s", tc.wantSub, joined)
			}
		})
	}
}
