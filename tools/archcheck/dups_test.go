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
	sampleDupBodyHash = "3f56b4d8270cb6c0"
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
			"move or reuse the helper as an exported function in an allowed shared package (see allowedInternalImports) with production callers",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected violation containing %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("new test duplicate fails naming first copy and guard-compliant test fix", func(t *testing.T) {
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
			"reuse an existing production-referenced exported helper from an allowed package, or mark this deliberate test copy with // dup-ok: <reason>",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected violation containing %q, got:\n%s", want, joined)
			}
		}
	})

	t.Run("mixed production and test duplicate suggests allowed shared package with production callers", func(t *testing.T) {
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
			"move or reuse the helper as an exported function in an allowed shared package (see allowedInternalImports) with production callers",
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
			"internal/domain/detached.go:5: // dup-ok must be placed directly above a plain function or package-level func var declaration",
			"internal/domain/detached.go:16: // dup-ok must be placed directly above a plain function or package-level func var declaration",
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
		want := "internal/domain/linedir.go:14: duplicate function body secondInFile (matches internal/domain/linedir.go:4 firstInFile); reuse firstInFile in internal/domain or mark deliberate copies with // dup-ok: <reason>"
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
		want := "internal/security/ctrl.go:3: duplicate function body hasCtrlSec (matches internal/domain/ctrl.go:3 hasCtrlDomain); move or reuse the helper as an exported function in an allowed shared package (see allowedInternalImports) with production callers, or mark deliberate copies with // dup-ok: <reason>"
		if len(v) != 1 || v[0] != want {
			t.Fatalf("expected single violation %q, got:\n%s", want, strings.Join(v, "\n"))
		}
		if code := run([]string{"-root", root, "-dup-baseline", emptyFile}); code != 1 {
			t.Fatalf("expected exit code 1 for empty -dup-baseline override, got %d", code)
		}
	})
}

func TestAlphaNormalisationCatchesRenamedBindingsWithoutFalsePositives(t *testing.T) {
	t.Run("renamed parameters and locals match as duplicates", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/hex_a.go", `package domain

func isValidHexCommit(sha string) bool {
	if len(sha) < 7 || len(sha) > 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
`)
		writeFixtureFile(t, root, "internal/domain/hex_b.go", `package domain

func isHexCommitSHA(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for idx := 0; idx < len(s); idx++ {
		ch := s[idx]
		ok := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if !ok {
			return false
		}
	}
	return true
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/hex_b.go:3: duplicate function body isHexCommitSHA (matches internal/domain/hex_a.go:3 isValidHexCommit)") {
			t.Fatalf("expected alpha-normalised duplicate violation, got:\n%s", joined)
		}
	})

	t.Run("renamed local shadowing predeclared identifier matches", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/tok_a_test.go", `package domain

func makeTokA(prefix string, n int) string {
	const chars = "abc"
	buf := make([]byte, n)
	limit := len(chars)
	for i := range buf {
		buf[i] = chars[i%limit]
	}
	return prefix + string(buf)
}
`)
		writeFixtureFile(t, root, "internal/security/tok_b_test.go", `package security

func makeTokB(p string, count int) string {
	const alphabet = "abc"
	b := make([]byte, count)
	max := len(alphabet)
	for idx := range b {
		b[idx] = alphabet[idx%max]
	}
	return p + string(b)
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/security/tok_b_test.go:3: duplicate function body makeTokB (matches internal/domain/tok_a_test.go:3 makeTokA)") {
			t.Fatalf("expected shadowed-local duplicate violation, got:\n%s", joined)
		}
	})

	t.Run("swapped parameter order, distinct selectors, struct keys, and package symbols do not collide", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/distinct.go", `package domain

import "strings"

type pair struct {
	Left  int
	Right int
}

func subOrderA(a, b int) int {
	if a == 0 {
		return 0
	}
	d := a - b
	return d
}

func subOrderB(a, b int) int {
	if a == 0 {
		return 0
	}
	d := b - a
	return d
}

func readLeft(p pair) int {
	if p.Left < 0 {
		return 0
	}
	v := p.Left + 1
	return v
}

func readRight(p pair) int {
	if p.Right < 0 {
		return 0
	}
	v := p.Right + 1
	return v
}

func buildLeft(x int) pair {
	if x < 0 {
		return pair{}
	}
	return pair{
		Left: x,
	}
}

func buildRight(x int) pair {
	if x < 0 {
		return pair{}
	}
	return pair{
		Right: x,
	}
}

func checkPrefix(s, sub string) bool {
	if s == "" {
		return false
	}
	return strings.HasPrefix(s, sub)
}

func checkSuffix(s, sub string) bool {
	if s == "" {
		return false
	}
	return strings.HasSuffix(s, sub)
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("expected distinct functions not to collide, got:\n%s", strings.Join(v, "\n"))
		}
	})
}

func TestMultiLineLiteralBodyMeetsLineFloor(t *testing.T) {
	root := seedMinimalCleanRepo(t)
	writeFixtureFile(t, root, "internal/domain/cfg.go", `package domain

type Cfg struct {
	A int
	B int
	C int
	D int
}

func defaultCfgA() Cfg {
	return Cfg{
		A: 1,
		B: 2,
		C: 3,
		D: 4,
	}
}
`)
	writeFixtureFile(t, root, "internal/domain/cfg_copy.go", `package domain

func defaultCfgCopy() Cfg {
	return Cfg{
		A: 1,
		B: 2,
		C: 3,
		D: 4,
	}
}
`)
	v, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	joined := strings.Join(v, "\n")
	if !strings.Contains(joined, "internal/domain/cfg_copy.go:3: duplicate function body defaultCfgCopy (matches internal/domain/cfg.go:10 defaultCfgA)") {
		t.Fatalf("expected multi-line struct literal duplicate violation, got:\n%s", joined)
	}
}

func TestTopLevelFuncLitScanningAndDupOK(t *testing.T) {
	t.Run("package-level var FuncLit duplicates plain func and another var FuncLit", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/fn.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/fnvar.go", "package security\n\nvar hasCtrlVar = func(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/security/fnvar.go:3: duplicate function body hasCtrlVar (matches internal/domain/fn.go:3 hasCtrlDomain)") {
			t.Fatalf("expected package-level FuncLit duplicate violation, got:\n%s", joined)
		}
	})

	t.Run("dup-ok directly above standalone and grouped var FuncLit passes", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/fn.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/fnvar.go", "package security\n\n// dup-ok: deliberate standalone func var\nvar hasCtrlVar = func(s string) bool {\n"+sampleDupBody+"\n}\n\nvar (\n\t// dup-ok: deliberate grouped func var\n\thasCtrlGrouped = func(s string) bool {\n"+sampleDupBody+"\n\t}\n)\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("expected dup-ok on var FuncLit to pass, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("parenthesised package-level var FuncLit still triggers duplicate detection", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/fn.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/fnvar.go", "package security\n\nvar hasCtrlParen = (func(s string) bool {\n"+sampleDupBody+"\n})\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/security/fnvar.go:3: duplicate function body hasCtrlParen (matches internal/domain/fn.go:3 hasCtrlDomain)") {
			t.Fatalf("expected parenthesised package-level FuncLit duplicate violation, got:\n%s", joined)
		}
	})

	t.Run("dup-ok without reason on var FuncLit fails", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/fn.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/fnvar.go", "package security\n\n// dup-ok\nvar hasCtrlVar = func(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "// dup-ok requires a non-empty reason") || !strings.Contains(joined, "duplicate function body hasCtrlVar") {
			t.Fatalf("expected missing-reason and duplicate violations for var FuncLit, got:\n%s", joined)
		}
	})
}

func TestRemediationGuidanceCompliesWithArchCheckGuards(t *testing.T) {
	t.Run("cross-package test duplicate advice does not suggest unlisted test-support package and passes guards when followed", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/helper_test.go", "package domain\n\nfunc checkDomainCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/helper_test.go", "package security\n\nfunc checkSecCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if strings.Contains(joined, "move the helper to a shared test-support package") {
			t.Fatalf("advice must not suggest creating an unlisted test-support package, got:\n%s", joined)
		}
		if !strings.Contains(joined, "// dup-ok: <reason>") {
			t.Fatalf("expected advice to mention // dup-ok: <reason>, got:\n%s", joined)
		}

		writeFixtureFile(t, root, "internal/security/helper_test.go", "package security\n\n// dup-ok: cross-package test helper; archcheck forbids test-only internal exports\nfunc checkSecCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("following printed advice should pass all archcheck guards, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("cross-package production duplicate passes all guards when moved to allowed package with production callers", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc hasCtrlDomain(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\nfunc hasCtrlSec(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) == 0 {
			t.Fatal("expected duplicate violation before applying remediation")
		}

		writeFixtureFile(t, root, "internal/domain/ctrl.go", "package domain\n\nfunc HasCtrl(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/ctrl.go", "package security\n\nimport \"github.com/mattpjohnston/open-agent-platform/internal/domain\"\n\nfunc checkCtrl(s string) bool { return domain.HasCtrl(s) }\n")
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("following production remediation should pass all archcheck guards, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("same-package test duplicate advice passes all guards when reused", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/security/a_test.go", "package security\n\nfunc helperA(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/security/b_test.go", "package security\n\nfunc helperB(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "reuse helperA in internal/security") {
			t.Fatalf("expected same-package reuse advice, got:\n%s", joined)
		}

		writeFixtureFile(t, root, "internal/security/b_test.go", "package security\n\nfunc callShared(s string) bool { return helperA(s) }\n")
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("reusing helper in same package should pass all archcheck guards, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("same-directory external test package does not recommend direct unexported reuse", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/a_test.go", "package domain\n\nfunc helperInternal(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/domain/b_test.go", "package domain_test\n\nfunc helperExternal(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if strings.Contains(joined, "reuse helperInternal in internal/domain") {
			t.Fatalf("advice must not recommend direct reuse across package domain and package domain_test, got:\n%s", joined)
		}
		if !strings.Contains(joined, "reuse an existing production-referenced exported helper") {
			t.Fatalf("expected cross-package test advice, got:\n%s", joined)
		}
	})

	t.Run("same-package test copy before production copy advises moving out of _test.go", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/a_test.go", "package domain\n\nfunc testOnlyHelper(s string) bool {\n"+sampleDupBody+"\n}\n")
		writeFixtureFile(t, root, "internal/domain/z.go", "package domain\n\nfunc prodHelper(s string) bool {\n"+sampleDupBody+"\n}\n")

		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if strings.Contains(joined, "reuse testOnlyHelper in internal/domain") {
			t.Fatalf("production code cannot directly call a helper defined in _test.go, got:\n%s", joined)
		}
		if !strings.Contains(joined, "move testOnlyHelper out of *_test.go into a non-test file in internal/domain") {
			t.Fatalf("expected move-out-of-test advice, got:\n%s", joined)
		}
	})
}

func TestAlphaNormalisationNamedMapsTypeSwitchAndFuncLitScopes(t *testing.T) {
	t.Run("named map literal distinguishes swapped positional keys and matches renamed keys", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/maps.go", `package domain

type counts map[string]int

func first(key, other string) counts {
	if key == other {
		return nil
	}
	return counts{
		key: 1,
	}
}

func swapped(other, key string) counts {
	if other == key {
		return nil
	}
	return counts{
		key: 1,
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped positional keys in named map literal must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/domain/maps_dup.go", `package domain

func renamed(k, other string) counts {
	if k == other {
		return nil
	}
	return counts{
		k: 1,
	}
}
`)
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/maps_dup.go:3: duplicate function body renamed (matches internal/domain/maps.go:5 first)") {
			t.Fatalf("renamed key in named map literal must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("cross-package and elided named map literals rewrite map keys", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/maptypes.go", `package domain

type Counts map[string]int

type Bag []Counts
`)
		writeFixtureFile(t, root, "internal/security/m1.go", `package security

import "github.com/mattpjohnston/open-agent-platform/internal/domain"

func buildOne(key, other string) domain.Bag {
	if key == other {
		return nil
	}
	return domain.Bag{
		{key: 1},
	}
}

func buildSwapped(other, key string) domain.Bag {
	if other == key {
		return nil
	}
	return domain.Bag{
		{key: 1},
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped keys in elided cross-package map slice must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/security/m2.go", `package security

import "github.com/mattpjohnston/open-agent-platform/internal/domain"

func buildRenamed(k, other string) domain.Bag {
	if k == other {
		return nil
	}
	return domain.Bag{
		{k: 1},
	}
}
`)
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/security/m2.go:5: duplicate function body buildRenamed (matches internal/security/m1.go:5 buildOne)") {
			t.Fatalf("renamed key in elided cross-package map slice must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("generic map-constrained type parameter distinguishes swapped keys and matches renamed keys", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/genmaps.go", `package domain

func first[M ~map[string]int](key, other string) M {
	if key == other {
		return nil
	}
	return M{
		key: 1,
	}
}

func swapped[M ~map[string]int](other, key string) M {
	if other == key {
		return nil
	}
	return M{
		key: 1,
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped positional keys in generic map literal must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/domain/genmaps_dup.go", `package domain

func renamed[N ~map[string]int](k, other string) N {
	if k == other {
		return nil
	}
	return N{
		k: 1,
	}
}
`)
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/genmaps_dup.go:3: duplicate function body renamed (matches internal/domain/genmaps.go:3 first)") {
			t.Fatalf("renamed key in generic map literal must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("generic container instantiation preserves element map type for elided literals", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/genbag.go", `package domain

type Counts map[string]int

type Bag[T any] []T

func first(key, other string) Bag[Counts] {
	if key == other {
		return nil
	}
	return Bag[Counts]{
		{key: 1},
	}
}

func swapped(other, key string) Bag[Counts] {
	if other == key {
		return nil
	}
	return Bag[Counts]{
		{key: 1},
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped keys in generic container instantiation must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/domain/genbag_dup.go", `package domain

func renamed(k, other string) Bag[Counts] {
	if k == other {
		return nil
	}
	return Bag[Counts]{
		{k: 1},
	}
}
`)
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/genbag_dup.go:3: duplicate function body renamed (matches internal/domain/genbag.go:7 first)") {
			t.Fatalf("renamed key in generic container instantiation must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("union container constraint preserves nested element map type for elided literals", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/unionbag.go", `package domain

type Counts map[string]int
type BagA []Counts
type BagB []Counts

func first[B BagA | BagB](key, other string) B {
	if key == other {
		return nil
	}
	return B{
		{key: 1},
	}
}

func swapped[B BagA | BagB](other, key string) B {
	if other == key {
		return nil
	}
	return B{
		{key: 1},
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped keys in union container constraint must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/domain/unionbag_dup.go", `package domain

func renamed[C BagA | BagB](k, other string) C {
	if k == other {
		return nil
	}
	return C{
		{k: 1},
	}
}
`)
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/unionbag_dup.go:3: duplicate function body renamed (matches internal/domain/unionbag.go:7 first)") {
			t.Fatalf("renamed key in union container constraint must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("dependent generic constraints preserve nested map element types", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/depgen.go", `package domain

func first[M ~map[string]int, B ~[]M](key, other string) B {
	if key == other {
		return nil
	}
	return B{
		{key: 1},
	}
}

func swapped[M ~map[string]int, B ~[]M](other, key string) B {
	if other == key {
		return nil
	}
	return B{
		{key: 1},
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped keys in dependent generic constraint must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}

		writeFixtureFile(t, root, "internal/domain/depgen_dup.go", `package domain

func renamed[N ~map[string]int, C ~[]N](k, other string) C {
	if k == other {
		return nil
	}
	return C{
		{k: 1},
	}
}
`)
		v, err = CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/depgen_dup.go:3: duplicate function body renamed (matches internal/domain/depgen.go:3 first)") {
			t.Fatalf("renamed key in dependent generic constraint must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("recursive union map resolves lazily without exponential expansion", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/rectree.go", `package domain

type Tree map[*Tree]Tree
type A Tree
type B Tree

func buildA[T A | B](k *Tree, other *Tree) T {
	if k == other {
		return nil
	}
	return T{
		k: {},
	}
}

func buildSwapped[T A | B](other *Tree, k *Tree) T {
	if other == k {
		return nil
	}
	return T{
		k: {},
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		if len(v) != 0 {
			t.Fatalf("swapped keys in recursive union map must not false-positive, got:\n%s", strings.Join(v, "\n"))
		}
	})

	t.Run("renamed loop and goto labels normalise identically", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/labels.go", `package domain

func first(xs [][]int) int {
	total := 0
Outer:
	for _, row := range xs {
		for _, x := range row {
			if x == 0 {
				continue Outer
			}
			total += x
		}
	}
	return total
}

func second(xs [][]int) int {
	total := 0
Rows:
	for _, row := range xs {
		for _, x := range row {
			if x == 0 {
				continue Rows
			}
			total += x
		}
	}
	return total
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/labels.go:17: duplicate function body second (matches internal/domain/labels.go:3 first)") {
			t.Fatalf("renamed loop label must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("recursive func variable signature parameter names normalise identically", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/recwalk.go", `package domain

func walkA(root string) error {
	var walk func(relDir string) error
	walk = func(relDir string) error {
		if relDir == "" {
			return nil
		}
		return walk("")
	}
	return walk(root)
}

func walkB(root string) error {
	var walk func(path string) (err error)
	walk = func(path string) error {
		if path == "" {
			return nil
		}
		return walk("")
	}
	return walk(root)
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/recwalk.go:14: duplicate function body walkB (matches internal/domain/recwalk.go:3 walkA)") {
			t.Fatalf("renamed FuncType parameter/result names must match duplicate, got:\n%s", joined)
		}
	})

	t.Run("stdlib template FuncMap literals distinguish swapped keys and match renamed keys", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			imp  string
		}{
			{name: "text_template", imp: "text/template"},
			{name: "html_template", imp: "html/template"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := seedMinimalCleanRepo(t)
				writeFixtureFile(t, root, "internal/security/funcs.go", "package security\n\nimport \""+tc.imp+"\"\n\nfunc first(key, other string) template.FuncMap {\n\tif key == other {\n\t\treturn nil\n\t}\n\treturn template.FuncMap{\n\t\tkey: func() {},\n\t}\n}\n\nfunc swapped(other, key string) template.FuncMap {\n\tif other == key {\n\t\treturn nil\n\t}\n\treturn template.FuncMap{\n\t\tkey: func() {},\n\t}\n}\n")
				v, err := CheckRepo(root)
				if err != nil {
					t.Fatalf("CheckRepo error: %v", err)
				}
				if len(v) != 0 {
					t.Fatalf("swapped keys in %s.FuncMap must not false-positive, got:\n%s", tc.imp, strings.Join(v, "\n"))
				}

				writeFixtureFile(t, root, "internal/security/funcs_dup.go", "package security\n\nimport \""+tc.imp+"\"\n\nfunc renamed(k, other string) template.FuncMap {\n\tif k == other {\n\t\treturn nil\n\t}\n\treturn template.FuncMap{\n\t\tk: func() {},\n\t}\n}\n")
				v, err = CheckRepo(root)
				if err != nil {
					t.Fatalf("CheckRepo error: %v", err)
				}
				joined := strings.Join(v, "\n")
				if !strings.Contains(joined, "internal/security/funcs_dup.go:5: duplicate function body renamed (matches internal/security/funcs.go:5 first)") {
					t.Fatalf("renamed key in %s.FuncMap must match duplicate, got:\n%s", tc.imp, joined)
				}
			})
		}
	})

	t.Run("type-switch guard variable does not shadow case type expression", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/ts.go", `package domain

type event struct {
	ID string
}

func inspectA(x any) string {
	switch event := x.(type) {
	case event:
		return event.ID
	default:
		return ""
	}
}

func inspectB(x any) string {
	switch e := x.(type) {
	case event:
		return e.ID
	default:
		return ""
	}
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/ts.go:16: duplicate function body inspectB (matches internal/domain/ts.go:7 inspectA)") {
			t.Fatalf("expected type-switch guard renaming to match duplicate, got:\n%s", joined)
		}
	})

	t.Run("func literal parameter does not shadow signature types", func(t *testing.T) {
		root := seedMinimalCleanRepo(t)
		writeFixtureFile(t, root, "internal/domain/fl.go", `package domain

type event struct {
	ID string
}

func makeA() func(event) event {
	fn := func(event event) event {
		if event.ID == "" {
			return event
		}
		return event
	}
	return fn
}

func makeB() func(event) event {
	fn := func(e event) event {
		if e.ID == "" {
			return e
		}
		return e
	}
	return fn
}
`)
		v, err := CheckRepo(root)
		if err != nil {
			t.Fatalf("CheckRepo error: %v", err)
		}
		joined := strings.Join(v, "\n")
		if !strings.Contains(joined, "internal/domain/fl.go:17: duplicate function body makeB (matches internal/domain/fl.go:7 makeA)") {
			t.Fatalf("expected func literal parameter shadowing signature type to match duplicate, got:\n%s", joined)
		}
	})
}

func TestBaselineWordingDoesNotClaimToolEnforcedShrinkOnly(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, rel := range []string{dupBaselineRelPath, "tools/archcheck/main.go", "tools/archcheck/dups.go"} {
		raw, err := root.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "shrink-only") {
			t.Fatalf("%s must not claim the baseline is tool-enforced shrink-only", rel)
		}
	}
}
