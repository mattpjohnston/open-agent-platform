package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchCheckTestGosecNolint(t *testing.T) {
	tests := []struct {
		name      string
		relPath   string
		src       string
		wantError bool
	}{
		{
			name:      "reject line nolint:gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec // fixture path (2026-12-21)\n}\n",
			wantError: true,
		},
		{
			name:      "reject whitespace line nolint:gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t // nolint:gosec // fixture path (2026-12-21)\n}\n",
			wantError: true,
		},
		{
			name:      "reject gosec first in mixed nolint list in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec,nilerr // fixture path (2026-12-21)\n}\n",
			wantError: true,
		},
		{
			name:      "reject gosec later in spaced mixed nolint list in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr, gosec, unparam // fixture path (2026-12-21)\n}\n",
			wantError: true,
		},
		{
			name:      "reject block comment nolint:gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/*nolint:gosec // fixture path (2026-12-21)*/\n\t_ = t\n}\n",
			wantError: true,
		},
		{
			name:      "reject block comment mixed nolint list with gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/* nolint:nilerr, gosec // fixture path (2026-12-21) */\n\t_ = t\n}\n",
			wantError: true,
		},
		{
			name:      "reject uppercase gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:GOSEC // fixture path (2026-12-21)\n}\n",
			wantError: true,
		},
		{
			name:      "reject multiline block comment nolint:gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/*\n\tnolint:gosec // fixture path (2026-12-21)\n\t*/\n\t_ = t\n}\n",
			wantError: true,
		},
		{
			name:      "allow dated nolint:gosec in production file",
			relPath:   "internal/security/sample.go",
			src:       "package security\n\nfunc prodHelper() {\n\t//nolint:gosec // verified production exception (2026-12-21)\n\t_ = 1\n}\n",
			wantError: false,
		},
		{
			name:      "allow non-gosec nolint in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr // intentional test path (2026-12-21)\n}\n",
			wantError: false,
		},
		{
			name:      "allow prefix-similar linter name in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec2 // hypothetical linter (2026-12-21)\n}\n",
			wantError: false,
		},
		{
			name:      "allow word gosec inside reason of non-gosec nolint in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr // not a gosec issue (2026-12-21)\n}\n",
			wantError: false,
		},
		{
			name:      "allow string literal containing nolint:gosec in test file",
			relPath:   "internal/security/sample_test.go",
			src:       "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = \"//nolint:gosec // fixture text (2026-12-21)\"\n}\n",
			wantError: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := seedMinimalCleanRepo(t)
			full := filepath.Join(root, tc.relPath)
			if err := os.WriteFile(full, []byte(tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			violations, err := CheckRepo(root)
			if err != nil {
				t.Fatalf("CheckRepo error: %v", err)
			}
			joined := strings.Join(violations, "\n")
			if tc.wantError {
				for _, want := range []string{"//nolint:gosec", ".golangci.yml", "remove", "narrow"} {
					if !strings.Contains(joined, want) {
						t.Fatalf("expected violation containing %q, got:\n%s", want, joined)
					}
				}
				return
			}
			if len(violations) > 0 {
				t.Fatalf("expected no violations, got:\n%s", joined)
			}
		})
	}
}
