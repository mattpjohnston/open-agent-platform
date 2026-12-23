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
		dupBaselineRelPath:             "# Duplicate-body baseline for test fixture.\n",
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
			wantSub: "cannot import I/O or non-pure package os",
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
			name: "domain importing net",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/domain/net.go"), []byte("package domain\nimport \"net\"\nvar _ = net.IPv4len\n"), 0o600)
			},
			wantSub: "cannot import I/O or non-pure package net",
		},
		{
			name: "unapproved subpackage under internal/domain",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				sub := filepath.Join(root, "internal/domain/sub")
				_ = os.MkdirAll(sub, 0o750)
				_ = os.WriteFile(filepath.Join(sub, "sub.go"), []byte("package sub\nimport \"os\"\nvar _ = os.DevNull\n"), 0o600)
			},
			wantSub: "unapproved package directory internal/domain/sub",
		},
		{
			name: "unapproved top-level internal package",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				sub := filepath.Join(root, "internal/rogue")
				_ = os.MkdirAll(sub, 0o750)
				_ = os.WriteFile(filepath.Join(sub, "r.go"), []byte("package rogue\n"), 0o600)
			},
			wantSub: "unapproved package directory internal/rogue",
		},
		{
			name: "unqualified dynamic interpolation in boundary error inside security",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/err.go"), []byte("package security\nimport \"fmt\"\nfunc InvalidInputError(s string) error { return nil }\nfunc Fail(x string) error { msg := fmt.Sprintf(\"bad %s\", x); return InvalidInputError(msg) }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant value in security.InvalidInputError",
		},
		{
			name: "aliased security boundary error leak",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				sub := filepath.Join(root, "internal/proxy")
				_ = os.MkdirAll(sub, 0o750)
				_ = os.WriteFile(filepath.Join(sub, "p.go"), []byte("package proxy\nimport sec \"github.com/mattpjohnston/open-agent-platform/internal/security\"\nfunc Leak(tok string) error { return sec.InvalidInputError(tok) }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant value in security.InvalidInputError",
		},
		{
			name: "keyed BoundaryError composite literal leak",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				sub := filepath.Join(root, "internal/proxy")
				_ = os.MkdirAll(sub, 0o750)
				_ = os.WriteFile(filepath.Join(sub, "lit.go"), []byte("package proxy\nimport (\n\t\"fmt\"\n\tsec \"github.com/mattpjohnston/open-agent-platform/internal/security\"\n)\nfunc Leak(tok string) error { return &sec.BoundaryError{Code: \"bad\", Reason: fmt.Sprintf(\"leak %s\", tok)} }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant field Reason in BoundaryError",
		},
		{
			name: "positional BoundaryError composite literal leak",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/lit.go"), []byte("package security\ntype BoundaryError struct{ Code, Reason string; Sentinel error }\nfunc Leak(tok string) *BoundaryError { return &BoundaryError{\"bad\", tok, nil} }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant field in BoundaryError",
		},
		{
			name: "elided slice BoundaryError composite literal leak",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				sub := filepath.Join(root, "internal/proxy")
				_ = os.MkdirAll(sub, 0o750)
				_ = os.WriteFile(filepath.Join(sub, "elided.go"), []byte("package proxy\nimport sec \"github.com/mattpjohnston/open-agent-platform/internal/security\"\nfunc LeakList(tok string) []*sec.BoundaryError { return []*sec.BoundaryError{{Code: \"bad\", Reason: tok}} }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant field Reason in BoundaryError",
		},
		{
			name: "post-construction BoundaryError field mutation leak",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/mut.go"), []byte("package security\ntype BoundaryError struct{ code, reason string }\nfunc Mutate(e *BoundaryError, tok string) { e.reason = tok }\n"), 0o600)
			},
			wantSub: "dynamic post-construction write to BoundaryError.reason",
		},
		{
			name: "multi-return tuple write to BoundaryError field",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/mut2.go"), []byte("package security\ntype BoundaryError struct{ code, reason string }\nfunc pair() (int, string) { return 0, \"x\" }\nfunc MutateTuple(e *BoundaryError) { _, e.reason = pair() }\n"), 0o600)
			},
			wantSub: "dynamic post-construction write to BoundaryError.reason",
		},
		{
			name: "nested slice BoundaryError elided composite literal",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/nested.go"), []byte("package security\ntype BoundaryError struct{ code, reason string }\nfunc Nested(tok string) [][]*BoundaryError { return [][]*BoundaryError{{{code: \"bad\", reason: tok}}} }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant field reason in BoundaryError",
		},
		{
			name: "map key BoundaryError elided composite literal",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/mapkey.go"), []byte("package security\ntype BoundaryError struct{ code, reason string }\nfunc MapKey(tok string) map[BoundaryError]int { return map[BoundaryError]int{{code: \"bad\", reason: tok}: 1} }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant field reason in BoundaryError",
		},
		{
			name: "gopkg.in yaml.v3 selector does not mask dead internal method",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/mattpjohnston/open-agent-platform\n\ngo 1.27\n\nrequire (\n\tgithub.com/spf13/cobra v1.10.2\n\tgopkg.in/yaml.v3 v3.0.1\n)\n"), 0o600)
				_ = os.WriteFile(filepath.Join(root, "internal/domain/deadmethod.go"), []byte("package domain\nfunc (Model) Unmarshal() {}\n"), 0o600)
				proxyDir := filepath.Join(root, "internal/proxy")
				_ = os.MkdirAll(proxyDir, 0o750)
				_ = os.WriteFile(filepath.Join(proxyDir, "cfg.go"), []byte("package proxy\nimport \"gopkg.in/yaml.v3\"\nfunc Load(b []byte, v any) error { return yaml.Unmarshal(b, v) }\n"), 0o600)
			},
			wantSub: "dead exported symbol internal/domain.Unmarshal",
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
			name: "aliased os.Exit outside cmd",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/exit.go"), []byte("package security\nimport o \"os\"\nfunc Die() { o.Exit(1) }\n"), 0o600)
			},
			wantSub: "os.Exit forbidden outside cmd/ and tools/",
		},
		{
			name: "whitespace nolint without date",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/nl.go"), []byte("package security\n// nolint:gosec // missing date\nfunc Ok() {}\n"), 0o600)
			},
			wantSub: "//nolint must include both a reason comment and YYYY-MM-DD date",
		},
		{
			name: "block nolint without date or reason",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/nl2.go"), []byte("package security\n/*nolint:gosec*/\nfunc Ok2() {}\n"), 0o600)
			},
			wantSub: "//nolint must include both a reason comment and YYYY-MM-DD date",
		},
		{
			name: "triple-slash nolint without date",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/security/nl3.go"), []byte("package security\n///nolint:gosec // missing date\nfunc Ok3() {}\n"), 0o600)
			},
			wantSub: "//nolint must include both a reason comment and YYYY-MM-DD date",
		},
		{
			name: "test-only dead exported internal function",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "internal/domain/dead.go"), []byte("package domain\nfunc DeadHelper() {}\n"), 0o600)
				_ = os.WriteFile(filepath.Join(root, "internal/domain/dead_test.go"), []byte("package domain\nimport \"testing\"\nfunc TestDeadHelper(t *testing.T) { DeadHelper() }\n"), 0o600)
			},
			wantSub: "dead exported symbol internal/domain.DeadHelper",
		},
		{
			name: "forbidden cloud sdk marked indirect in go.mod",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/mattpjohnston/open-agent-platform\n\nrequire github.com/aws/aws-sdk-go v1.0.0 // indirect\n"), 0o600)
			},
			wantSub: "forbidden cloud SDK dependency",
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
		{
			name: "forbidden layer import gate -> scm",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.MkdirAll(filepath.Join(root, "internal/gate"), 0o750)
				_ = os.MkdirAll(filepath.Join(root, "internal/scm"), 0o750)
				_ = os.WriteFile(filepath.Join(root, "internal/scm/pub.go"), []byte("package scm\nfunc Touch() {}\n"), 0o600)
				_ = os.WriteFile(filepath.Join(root, "internal/gate/bad.go"), []byte("package gate\nimport \"github.com/mattpjohnston/open-agent-platform/internal/scm\"\nfunc Bad() { scm.Touch() }\n"), 0o600)
			},
			wantSub: "forbidden layer dependency internal/gate -> internal/scm",
		},
		{
			name: "dynamic reason in GateBlockedError",
			mutate: func(t *testing.T, root string) {
				t.Helper()
				_ = os.MkdirAll(filepath.Join(root, "internal/gate"), 0o750)
				_ = os.WriteFile(filepath.Join(root, "internal/gate/dyn.go"), []byte("package gate\nimport \"github.com/mattpjohnston/open-agent-platform/internal/security\"\nfunc Fail(x string) error { return security.GateBlockedError(x) }\n"), 0o600)
			},
			wantSub: "dynamic or non-constant value in security.GateBlockedError",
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
