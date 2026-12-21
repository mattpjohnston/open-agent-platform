package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	sampleDupBody = `	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false`
	sampleDupBodyHash = "55ed1c23819cec48"
)

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateBodyRuleBehaviour(t *testing.T) {
	t.Run("new production duplicate fails naming first copy and owning package fix", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		for _, want := range []string{
			"internal/security/ctrl.go:3: duplicate function body hasCtrlSec",
			"matches internal/domain/ctrl.go:3 hasCtrlDomain",
			"move the helper to its owning shared package",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected violation containing %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("new test duplicate fails naming first copy and test-support package fix", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/helper_test.go", "package domain\n\nfunc checkDomainCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/helper_test.go", "package security\n\nfunc checkSecCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		for _, want := range []string{
			"internal/security/helper_test.go:3: duplicate function body checkSecCtrl",
			"matches internal/domain/helper_test.go:3 checkDomainCtrl",
			"move the helper to a shared test-support package",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected violation containing %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("mixed production and test duplicate suggests owning shared package", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl_test.go", "package security\n\nfunc checkSecCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		for _, want := range []string{
			"internal/security/ctrl_test.go:3: duplicate function body checkSecCtrl",
			"matches internal/domain/ctrl.go:3 hasCtrlDomain",
			"move the helper to its owning shared package",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected violation containing %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("whitespace, nested node comments, and differing signatures still match identical AST body", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/norm.go", "package domain\n\nfunc firstCopy(s string) bool {\n\t// doc comment on local type\n\ttype local struct {\n\t\tlimit int // field comment\n\t}\n\tconst del = 0x7f // trailing value comment\n\tcfg := local{limit: 0x20}\n\tfor i := 0; i < len(s); i++ {\n\t\tif int(s[i]) < cfg.limit || s[i] == del {\n\t\t\treturn true\n\t\t}\n\t}\n\n\treturn false\n}\n")
		writeFixtureFile(t, root, "internal/security/norm.go", "package security\n\nfunc secondCopy(s []byte) (found bool) { type local struct { limit int }; const del = 0x7f; cfg := local{limit: 0x20}; for i := 0; i < len(s); i++ { if int(s[i]) < cfg.limit || s[i] == del { return true } }; return false }\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/security/norm.go:3: duplicate function body secondCopy (matches internal/domain/norm.go:3 firstCopy)") {
			t.Fatalf("expected normalised duplicate violation, got:\n%s", joined)
		}
	})

	t.Run("valid dup-ok comment in attached doc group passes", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\n// dup-ok: internal/domain stays zero-I/O and cannot import internal/security\n// hasCtrlDomain reports whether s contains ASCII control bytes.\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("expected no violations with valid dup-ok, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("valid short dup-ok reason on second copy passes", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\n// hasCtrlSec checks control bytes.\n// dup-ok: IO\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("expected no violations with valid dup-ok on second copy, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("dup-ok without reason fails and does not exempt duplicate", func(t *testing.T) {
		cases := []struct {
			name    string
			comment string
		}{
			{name: "bare directive", comment: "// dup-ok"},
			{name: "empty after colon", comment: "// dup-ok:   "},
			{name: "missing colon", comment: "// dup-ok domain pure"},
			{name: "dashes only", comment: "// dup-ok: ---"},
			{name: "punctuation only", comment: "// dup-ok: !!!"},
			{name: "block comment form", comment: "/* dup-ok: domain pure */"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				root := seedMinimalCleanRepo(t)
				writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
				writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\n"+tc.comment+"\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")

				v, err := CheckRepo(root)
				if err != nil {
					t.Fatalf("CheckRepo error: %v", err)
				}
				joined := strings.Join(v, "\n")
				if !strings.Contains(joined, "// dup-ok requires a non-empty reason") {
					t.Fatalf("expected missing-reason violation, got:\n%s", joined)
				}
				if !strings.Contains(joined, "duplicate function body hasCtrlSec") {
					t.Fatalf("expected duplicate violation to remain active, got:\n%s", joined)
				}
			})
		}
	})

	t.Run("detached or method dup-ok comment fails", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/detached.go", "package domain\n\ntype thing struct{}\n\n// dup-ok: separated by blank line\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n\n// dup-ok: placed on method\nfunc (thing) m(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		for _, want := range []string{
			"internal/domain/detached.go:5: // dup-ok must be placed directly above a plain function declaration",
			"internal/domain/detached.go:16: // dup-ok must be placed directly above a plain function declaration",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected misplaced dup-ok violation %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("methods and short functions under five lines are ignored while five lines fail", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ok.go", "package domain\n\ntype a struct{}\nfunc (a) sameMethod(s string) bool {\n"+sampleDupBody+"\n}\nfunc shortOne(x int) int {\n\t// comment does not inflate canonical lines\n\tv := x + 1\n\treturn v * 2\n}\n")
		writeFixtureFile(t, root, "internal/security/ok.go", "package security\n\ntype b struct{}\nfunc (b) otherMethod(s string) bool {\n"+sampleDupBody+"\n}\nfunc shortTwo(x int) int {\n\tv := x + 1\n\treturn v * 2\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("expected methods and 4-line functions to be ignored, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/domain/five.go", "package domain\n\nfunc fiveOne(x int) {\n\tif x < 0 {\n\t\treturn\n\t}\n}\n")
		writeFixtureFile(t, root, "internal/security/five.go", "package security\n\nfunc fiveTwo(x int) {\n\tif x < 0 {\n\t\treturn\n\t}\n}\n")

		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/security/five.go:3: duplicate function body fiveTwo (matches internal/domain/five.go:3 fiveOne)") {
			t.Fatalf("expected 5-line duplicate to fail, got:\n%s", joined)
		}
	})

	t.Run("baseline suppresses listed copy, rejects new third copy, and turns stale when resolved", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, dupBaselineRelPath, "internal/security/ctrl.go hasCtrlSec "+sampleDupBodyHash+"\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("expected baselined pair to pass, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/store/ctrl.go", "package store\n\nfunc hasCtrlStore(s string) bool {\n"+sampleDupBody+"\n}\n")
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/store/ctrl.go:3: duplicate function body hasCtrlStore (matches internal/domain/ctrl.go:3 hasCtrlDomain)") {
			t.Fatalf("expected new third copy to fail even with second copy baselined, got:\n%s", joined)
		}

		if err := os.Remove(filepath.Join(root, "internal/store/ctrl.go")); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\n// dup-ok: deliberate test copy\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined = strings.Join(v, "\n")
		for _, want := range []string{
			"stale duplicate-body baseline entry internal/security/ctrl.go hasCtrlSec (" + sampleDupBodyHash + ")",
			"delete it from the baseline",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected stale baseline violation containing %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("line directives do not spoof physical line numbers or copy order", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/linedir.go", "package domain\n\n//line fake.go:900\nfunc firstInFile(s string) bool {\n"+sampleDupBody+"\n}\n\n//line fake.go:1\nfunc secondInFile(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		want := "internal/domain/linedir.go:14: duplicate function body secondInFile (matches internal/domain/linedir.go:4 firstInFile); move the helper to its owning shared package or mark deliberate copies with // dup-ok: <reason>"
		if len(v) != 1 || v[0] != want {
			t.Fatalf("expected single violation %q, got:\n%s", want, strings.Join(v, "\n"))
		}
	})

	t.Run("stale baseline entry fails with delete instruction", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, dupBaselineRelPath, "# baseline\ninternal/security/old.go oldCopy 0123456789abcdef\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		for _, want := range []string{
			"stale duplicate-body baseline entry internal/security/old.go oldCopy (0123456789abcdef)",
			"delete it from the baseline",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected stale baseline violation containing %q, got:\n%s", want, joined)
			}
		}
	})
}

func TestDuplicateBodyBaselineFailsLoudly(t *testing.T) {
	t.Run("missing baseline file returns error", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(dupBaselineRelPath))); err != nil {
			t.Fatal(err)
		}

		_, err := CheckRepo(root)
		if err == nil {
			t.Fatal("expected error for missing baseline file, got nil")
		}
		if !strings.Contains(err.Error(), "read duplicate-body baseline") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("directory at baseline path returns error", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		target := filepath.Join(root, filepath.FromSlash(dupBaselineRelPath))
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(target, 0o750); err != nil {
			t.Fatal(err)
		}

		_, err := CheckRepo(root)
		if err == nil {
			t.Fatal("expected error for directory baseline path, got nil")
		}
	})

	t.Run("non-regular file at baseline path returns error", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		_, err := checkRepo(root, os.DevNull)
		if err == nil {
			t.Fatal("expected error for non-regular baseline file, got nil")
		}
		if !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("expected non-regular file error, got: %v", err)
		}
	})

	t.Run("unreadable baseline file returns error", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores file read permissions")
		}
		root := seedMinimalCleanRepo(t)
		target := filepath.Join(root, filepath.FromSlash(dupBaselineRelPath))
		if err := os.Chmod(target, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o600) })

		_, err := CheckRepo(root)
		if err == nil {
			t.Fatal("expected error for unreadable baseline file, got nil")
		}
	})

	malformedCases := []struct {
		name    string
		content string
		wantSub string
	}{
		{name: "wrong field count", content: "internal/security/ctrl.go onlyTwo\n", wantSub: "expected 3 fields"},
		{name: "path traversal", content: "../outside.go fn 0123456789abcdef\n", wantSub: "invalid relative Go path"},
		{name: "non-go path", content: "internal/security/readme.txt fn 0123456789abcdef\n", wantSub: "invalid relative Go path"},
		{name: "bad identifier", content: "internal/security/ctrl.go 123bad 0123456789abcdef\n", wantSub: "invalid Go function identifier"},
		{name: "bad hash", content: "internal/security/ctrl.go fn not-a-hex-hash!!\n", wantSub: "invalid 16-char hex hash"},
		{name: "duplicate baseline line", content: "internal/security/ctrl.go fn 0123456789abcdef\ninternal/security/ctrl.go fn 0123456789abcdef\n", wantSub: "duplicate entry"},
	}

	for _, tc := range malformedCases {
		t.Run("malformed baseline "+tc.name, func(t *testing.T) {
			root := seedMinimalCleanRepo(t)
			writeFixtureFile(t, root, dupBaselineRelPath, tc.content)

			_, err := CheckRepo(root)
			if err == nil {
				t.Fatalf("expected error for malformed baseline (%s), got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}

	t.Run("empty baseline flag fails loudly", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		if code := run([]string{"-root", root, "-dup-baseline", ""}); code == 0 {
			t.Fatal("expected non-zero exit code for empty -dup-baseline flag")
		}
	})

	t.Run("explicit empty baseline file via flag reports baselined duplicate", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, dupBaselineRelPath, "internal/security/ctrl.go hasCtrlSec "+sampleDupBodyHash+"\n")

		if code := run([]string{"-root", root}); code != 0 {
			t.Fatalf("expected default baseline run to pass, got exit %d", code)
		}
		emptyFile := filepath.Join(t.TempDir(), "empty.txt")
		if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		v, err := checkRepo(root, emptyFile)
		if err != nil {
			t.Fatalf("expected empty baseline file to load without error, got: %v", err)
		}
		want := "internal/security/ctrl.go:3: duplicate function body hasCtrlSec (matches internal/domain/ctrl.go:3 hasCtrlDomain); move the helper to its owning shared package or mark deliberate copies with // dup-ok: <reason>"
		if len(v) != 1 || v[0] != want {
			t.Fatalf("expected single violation %q, got:\n%s", want, strings.Join(v, "\n"))
		}
		if code := run([]string{"-root", root, "-dup-baseline", emptyFile}); code != 1 {
			t.Fatalf("expected exit code 1 for empty -dup-baseline override, got %d", code)
		}
	})
}
