package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchCheckTestGosecNolint(t *testing.T) {
	tests := []struct {
		name     string
		relPath  string
		src      string
		wantSubs []string
	}{
		{
			name:     "reject line nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec // fixture path (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "remove", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject whitespace line nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t // nolint:gosec // fixture path (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject gosec first in mixed nolint list in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec,nilerr // fixture path (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject gosec later in spaced mixed nolint list in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr, gosec, unparam // fixture path (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject block comment nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/*nolint:gosec // fixture path (2026-12-21)*/\n\t_ = t\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject block comment mixed nolint list with gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/* nolint:nilerr, gosec // fixture path (2026-12-21) */\n\t_ = t\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject uppercase gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:GOSEC // fixture path (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject multiline block comment nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/*\n\tnolint:gosec // fixture path (2026-12-21)\n\t*/\n\t_ = t\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject separate block comment followed by nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t /* note */ //nolint:gosec // fixture path (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject triple-slash nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t ///nolint:gosec // extra slash bypass (2026-12-23)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject extra-slash spaced nolint:gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //// nolint:gosec // extra slashes (2026-12-23)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject nolint:all with trailing prose without slashes in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:all tests only (2026-12-23)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject nolint:all prefix match in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:allstuff tests only (2026-12-23)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject nolint:gosec with trailing prose without slashes in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec tests only (2026-12-23)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml"},
		},
		{
			name:     "reject nolint:nilerr,all with trailing prose without slashes in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr,all tests only (2026-12-23)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject bare nolint in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint // blanket suppression (2026-12-21)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject space before colon nolint in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint :gosec // space before colon (2026-12-21)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject empty nolint list in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint: // empty list (2026-12-21)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject nolint:all in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:all // wildcard suppression (2026-12-21)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject nolint:nilerr,all in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr,all // wildcard in list (2026-12-21)\n}\n",
			wantSubs: []string{"blanket //nolint", "name the specific", ".golangci.yml"},
		},
		{
			name:     "reject leading empty comma before gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:,gosec // leading empty item (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml"},
		},
		{
			name:     "reject double comma before gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr,,gosec // empty middle item (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml"},
		},
		{
			name:     "reject dotted linter name before gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:foo.bar,gosec // dotted name (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml"},
		},
		{
			name:     "reject NBSP before gosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:\u00a0gosec // unicode space (2026-12-21)\n}\n",
			wantSubs: []string{"//nolint:gosec", ".golangci.yml"},
		},
		{
			name:     "reject line #nosec with rule ID in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t // #nosec G402\n}\n",
			wantSubs: []string{"#nosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject compact //#nosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //#nosec\n}\n",
			wantSubs: []string{"#nosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject block comment #nosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/* #nosec */\n\t_ = t\n}\n",
			wantSubs: []string{"#nosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject multiline block comment #nosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t/*\n\t * #nosec G402\n\t */\n\t_ = t\n}\n",
			wantSubs: []string{"#nosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:     "reject triple-slash #nosec in test file",
			relPath:  "internal/security/sample_test.go",
			src:      "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t ///#nosec G402\n}\n",
			wantSubs: []string{"#nosec", ".golangci.yml", "extend the _test.go exclusion there"},
		},
		{
			name:    "allow doc comment prose mentioning #nosec in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\n// TestSample documents that #nosec is banned in tests.\nfunc TestSample(t *testing.T) {\n\t_ = t\n}\n",
		},
		{
			name:    "allow dated nolint:gosec in production file",
			relPath: "internal/security/sample.go",
			src:     "package security\n\nfunc prodHelper() {\n\t//nolint:gosec // verified production exception (2026-12-21)\n\t_ = 1\n}\n",
		},
		{
			name:    "allow non-gosec nolint in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr // intentional test path (2026-12-21)\n}\n",
		},
		{
			name:    "allow prefix-similar linter name in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:gosec2 // hypothetical linter (2026-12-21)\n}\n",
		},
		{
			name:    "allow word gosec inside reason of non-gosec nolint in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr // not a gosec issue (2026-12-21)\n}\n",
		},
		{
			name:    "allow doc comment prose mentioning //nolint:gosec in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\n// TestSample documents that //nolint:gosec is banned in tests.\nfunc TestSample(t *testing.T) {\n\t_ = t\n}\n",
		},
		{
			name:    "allow non-gosec nolint whose reason mentions //nolint:gosec in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = t //nolint:nilerr // replaces old //nolint:gosec workaround (2026-12-21)\n}\n",
		},
		{
			name:    "allow string literal containing nolint:gosec in test file",
			relPath: "internal/security/sample_test.go",
			src:     "package security\n\nimport \"testing\"\n\nfunc TestSample(t *testing.T) {\n\t_ = \"//nolint:gosec // fixture text (2026-12-21)\"\n}\n",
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
			if len(tc.wantSubs) > 0 {
				for _, want := range tc.wantSubs {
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
