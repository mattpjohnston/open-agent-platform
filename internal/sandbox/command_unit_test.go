package sandbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestCommandDiffParserAndRunnerEdges(t *testing.T) {
	validDiffs := []struct {
		name string
		diff string
	}{
		{
			name: "standard_git_patch_modes_and_hunk",
			diff: "diff --git a/app.go b/app.go\n" +
				"old mode 100644\n" +
				"new mode 100755\n" +
				"index 09afAF..09afAF,777 100755\n" +
				"--- a/app.go\n" +
				"+++ b/app.go\n" +
				"@@ -1,2 +1,2 @@\n" +
				" ctx\n" +
				"-old\n" +
				"\\ No newline at end of file\n" +
				"+new\n" +
				"\\ No newline at end of file\n",
		},
		{
			name: "all_allowed_regular_mode_bounds",
			diff: "diff --git a/x b/x\nnew file mode 0100000\n" +
				"diff --git a/y b/y\nnew file mode 0100777\n" +
				"diff --git a/z b/z\ndeleted file mode 100644\n",
		},
		{
			name: "copy_and_dissimilarity_and_single_line_hunk",
			diff: "diff --git a/src.txt b/dst.txt\n" +
				"dissimilarity index 0%\n" +
				"copy from src.txt\n" +
				"copy to dst.txt\n" +
				"--- a/src.txt\t2026-12-10\n" +
				"+++ b/dst.txt\t2026-12-10\n" +
				"@@ -1 +1 @@ func f()\n" +
				"-a\n" +
				"+b\n",
		},
		{
			name: "quoted_mixed_and_multispace_git_headers",
			diff: "diff --git \"a/dir space/one.txt\" \"b/dir space/two.txt\"\n" +
				"diff --git \"a/q 1.txt\" b/plain.txt\n" +
				"diff --git a/plain.txt \"b/q 2.txt\"\n" +
				"diff --git a/two words.txt b/two words.txt\n" +
				"--- \"a/q 1.txt\"\n" +
				"+++ /dev/null\n",
		},
		{
			name: "trailing_no_newline_marker_outside_hunk",
			diff: "--- /dev/null\n+++ ok.txt\n@@ -0,0 +1 @@\n+x\n\\ No newline at end of file\n",
		},
	}
	for _, tc := range validDiffs {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := validatePluginDiffSafe(tc.diff); err != nil {
				t.Fatalf("expected valid diff %s to pass, got %v", tc.name, err)
			}
		})
	}

	invalidDiffs := []struct {
		name string
		diff string
		want error
	}{
		{"truncated_hunk_eof", "--- a/a\n+++ b/a\n@@ -1,2 +1,1 @@\n a\n", security.ErrPathDenied},
		{"truncated_hunk_next_file", "--- a/a\n+++ b/a\n@@ -1,2 +1,1 @@\ndiff --git a/b b/b\n", security.ErrPathDenied},
		{"extra_context_zero_rem", "--- a/a\n+++ b/a\n@@ -0,0 +1,1 @@\n \n", security.ErrPathDenied},
		{"extra_removal", "--- a/a\n+++ b/a\n@@ -0,0 +1,1 @@\n-x\n", security.ErrPathDenied},
		{"extra_addition", "--- a/a\n+++ b/a\n@@ -1,1 +0,0 @@\n+x\n", security.ErrPathDenied},
		{"malformed_hunk_line", "--- a/a\n+++ b/a\n@@ -1,1 +1,1 @@\nbadline\n", security.ErrPathDenied},
		{"control_in_trailing_backslash_marker", "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n\\ No newline\x01\n", security.ErrPathDenied},
		{"invalid_hunk_header_missing_close", "--- a/a\n+++ b/a\n@@ -1 +1\n", security.ErrPathDenied},
		{"invalid_hunk_header_suffix", "--- a/a\n+++ b/a\n@@ -1 +1 @@trailing\n", security.ErrPathDenied},
		{"invalid_hunk_header_missing_plus", "--- a/a\n+++ b/a\n@@ -1 1 @@\n", security.ErrPathDenied},
		{"invalid_hunk_header_empty_start", "--- a/a\n+++ b/a\n@@ - +1 @@\n", security.ErrPathDenied},
		{"invalid_hunk_header_empty_count", "--- a/a\n+++ b/a\n@@ -1, +1 @@\n", security.ErrPathDenied},
		{"invalid_hunk_header_nondigit", "--- a/a\n+++ b/a\n@@ -1,x +1 @@\n", security.ErrPathDenied},
		{"binary_files_header", "Binary files a/x and b/y differ\n", security.ErrPathDenied},
		{"mode_nondigit", "new file mode 100800\n", security.ErrSymlinkEscape},
		{"mode_below_zero", "new file mode 100/00\n", security.ErrSymlinkEscape},
		{"mode_empty", "new file mode \n", security.ErrSymlinkEscape},
		{"mode_control", "new file mode 100644\x01\n", security.ErrSymlinkEscape},
		{"index_extra_fields", "index 1111..2222 100644 extra\n", security.ErrSymlinkEscape},
		{"index_missing_dots", "index 11112222\n", security.ErrPathDenied},
		{"index_below_zero", "index 111/..2222\n", security.ErrPathDenied},
		{"index_above_nine", "index 111:..2222\n", security.ErrPathDenied},
		{"index_below_lower_a", "index 111`..2222\n", security.ErrPathDenied},
		{"index_above_lower_f", "index 111g..2222\n", security.ErrPathDenied},
		{"index_below_upper_a", "index 111@..2222\n", security.ErrPathDenied},
		{"index_above_upper_f", "index 111G..2222\n", security.ErrPathDenied},
		{"similarity_over_100", "similarity index 101%\n", security.ErrPathDenied},
		{"similarity_no_percent", "similarity index 50\n", security.ErrPathDenied},
		{"similarity_empty_pct", "similarity index %\n", security.ErrPathDenied},
		{"similarity_ctrl", "dissimilarity index 50\x01%\n", security.ErrPathDenied},
		{"copy_from_git", "copy from .git/config\n", security.ErrPathDenied},
		{"copy_to_mcp", "copy to .mcp.json\n", security.ErrPathDenied},
		{"rename_from_dev_null", "rename from /dev/null\n", security.ErrPathDenied},
		{"rename_to_dev_null", "rename to /dev/null\n", security.ErrPathDenied},
		{"copy_from_dev_null", "copy from /dev/null\n", security.ErrPathDenied},
		{"copy_to_dev_null", "copy to /dev/null\n", security.ErrPathDenied},
		{"diff_git_dev_null", "diff --git /dev/null b/ok.txt\n", security.ErrPathDenied},
		{"diff_git_ctrl", "diff --git a/ok\x01 b/ok\n", security.ErrPathDenied},
		{"diff_git_empty", "diff --git   \n", security.ErrPathDenied},
		{"diff_git_quoted_unterminated", "diff --git \"a/ok b/ok\n", security.ErrPathDenied},
		{"diff_git_quoted_missing_second", "diff --git \"a/ok\"   \n", security.ErrPathDenied},
		{"diff_git_quoted_bad_second_quote", "diff --git \"a/ok\" \"b/ok\n", security.ErrPathDenied},
		{"diff_git_quoted_first_forbidden", "diff --git \"a/.mcp.json\" b/ok.txt\n", security.ErrPathDenied},
		{"diff_git_quoted_second_forbidden", "diff --git \"a/ok.txt\" \"b/.git/x\"\n", security.ErrPathDenied},
		{"diff_git_mixed_first_forbidden", "diff --git a/.mcp.json \"b/ok.txt\"\n", security.ErrPathDenied},
		{"diff_git_mixed_second_forbidden", "diff --git a/ok.txt \"b/.mcp.json\"\n", security.ErrPathDenied},
		{"diff_git_spaced_first_forbidden", "diff --git a/.mcp.json/dir x b/ok.txt\n", security.ErrPathDenied},
		{"diff_git_spaced_second_forbidden", "diff --git a/ok.txt b/.git/hooks x\n", security.ErrPathDenied},
		{"diff_git_single_token", "diff --git onlyone\n", security.ErrPathDenied},
		{"diff_git_extra_token", "diff --git x y extra\n", security.ErrPathDenied},
		{"unified_ctrl", "--- a/ok\x01\n", security.ErrPathDenied},
		{"unified_empty", "+++   \n", security.ErrPathDenied},
		{"unified_quoted_bad", "+++ \"b/unterminated\n", security.ErrPathDenied},
		{"unified_backslash", "+++ b\\ok\n", security.ErrPathDenied},
		{"unified_embedded_quote", "+++ a\"b\n", security.ErrPathDenied},
		{"unified_bad_cquote_escape", "+++ \"b/\\q\"\n", security.ErrPathDenied},
		{"double_slash_p1_abs", "--- /dev/null\n+++ x//etc/passwd\n@@ -0,0 +1 @@\n+pwn\n", security.ErrPathDenied},
		{"dotdot_p1_escape", "--- /dev/null\n+++ x/../foo\n@@ -0,0 +1 @@\n+pwn\n", security.ErrPathDenied},
		{"dotdot_p1_root", "--- /dev/null\n+++ x/..\n@@ -0,0 +1 @@\n+pwn\n", security.ErrPathDenied},
		{"dotdot_p1_dot_prefix", "--- /dev/null\n+++ x/./../foo\n@@ -0,0 +1 @@\n+pwn\n", security.ErrPathDenied},
		{"dotdot_git_canceled", "--- /dev/null\n+++ a/.git/../foo\n@@ -0,0 +1 @@\n+pwn\n", security.ErrPathDenied},
		{"dotdot_b_canceled", "--- /dev/null\n+++ b/dir/../foo\n@@ -0,0 +1 @@\n+pwn\n", security.ErrPathDenied},
		{"nul_byte_in_hunk", "--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+\x00\n", security.ErrPathDenied},
	}
	for _, tc := range invalidDiffs {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := validatePluginDiffSafe(tc.diff); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v for %s, got %v", tc.want, tc.name, err)
			}
		})
	}

	// Verify CommandRunner guard branches and buffer/map helpers directly.
	var defaultNameRunner CommandRunner
	if defaultNameRunner.Name() != "command" {
		t.Fatalf("expected default runner name command, got %q", defaultNameRunner.Name())
	}
	r := &CommandRunner{RunnerName: " custom ", Command: []string{"true"}}
	if r.Name() != "custom" {
		t.Fatalf("expected trimmed runner name custom, got %q", r.Name())
	}
	ctx := context.Background()
	if _, err := r.Prepare(ctx, SandboxSpec{RunID: "valid-1", RepoDir: "  "}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on blank RepoDir, got %v", err)
	}
	if _, err := r.Start(ctx, nil); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on nil PreparedEnv, got %v", err)
	}
	if _, err := r.Exec(ctx, nil, ExecRequest{Argv: []string{"true"}}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on nil Instance, got %v", err)
	}
	inst := &Instance{RunID: "r1", WorkDir: t.TempDir(), Prepared: &PreparedEnv{}}
	if _, err := r.Exec(ctx, inst, ExecRequest{}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on empty argv, got %v", err)
	}
	if _, err := r.Exec(ctx, inst, ExecRequest{Argv: []string{"true"}, Stdin: strings.NewReader(strings.Repeat("a", maxCommandPluginStdinSize+1))}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on oversized stdin, got %v", err)
	}
	if _, err := r.ExtractDiff(ctx, nil); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on nil ExtractDiff instance, got %v", err)
	}
	if err := r.Destroy(ctx, nil); err != nil {
		t.Fatalf("expected nil error on Destroy(nil), got %v", err)
	}

	var buf bytes.Buffer
	lb := &limitedBuffer{buf: &buf, max: 4}
	_, _ = lb.Write([]byte("ab"))
	_, _ = lb.Write([]byte("cd"))
	_, _ = lb.Write([]byte("ef"))
	if buf.String() != "abcd" {
		t.Fatalf("expected limitedBuffer to cap strictly at 4 bytes, got %q", buf.String())
	}
	if cloneStringMap(map[string]string{}) != nil || mergeStringMaps(nil, nil) != nil {
		t.Fatal("expected nil for empty map helpers")
	}
	if merged := mergeStringMaps(map[string]string{"a": "1"}, map[string]string{"b": "2"}); merged["a"] != "1" || merged["b"] != "2" {
		t.Fatalf("unexpected mergeStringMaps result: %v", merged)
	}
	if m1 := mergeStringMaps(map[string]string{"a": "1"}, nil); m1["a"] != "1" {
		t.Fatalf("expected mergeStringMaps(a, nil) to keep a, got %v", m1)
	}
	if m2 := mergeStringMaps(nil, map[string]string{"b": "2"}); m2["b"] != "2" {
		t.Fatalf("expected mergeStringMaps(nil, b) to keep b, got %v", m2)
	}

	// Verify invalid Start work_dir mismatch, invalid JSON, unconfigured Command, Exec stdout/stderr, and ExtractDiff canary/fallback.
	var nilRunner *CommandRunner
	if _, err := nilRunner.Prepare(ctx, SandboxSpec{RunID: "r1", RepoDir: t.TempDir()}); !errors.Is(err, security.ErrPluginFailed) {
		t.Fatalf("expected ErrPluginFailed for nil CommandRunner, got %v", err)
	}
	badJSONRunner := &CommandRunner{Command: []string{"sh", "-c", "printf 'not-json\\n'"}}
	if _, err := badJSONRunner.Prepare(ctx, SandboxSpec{RunID: "r1", RepoDir: t.TempDir()}); !errors.Is(err, security.ErrPluginFailed) {
		t.Fatalf("expected ErrPluginFailed on invalid plugin JSON, got %v", err)
	}

	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, gitArgs := range [][]string{
		{"init", "-q"},
		{"add", "a.txt"},
		{"-c", "user.name=oap", "-c", "user.email=oap@example.com", "commit", "-qm", "init"},
	} {
		gitCmd := exec.CommandContext(ctx, "git", gitArgs...) //nolint:gosec // temp git repo init in unit test (2026-12-10)
		gitCmd.Dir = repoDir
		if out, err := gitCmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", gitArgs, err, string(out))
		}
	}
	workRoot := t.TempDir()
	badWorkDirRunner := &CommandRunner{Command: []string{"sh", "-c", `printf '{"protocol":"oap.plugin.v1","work_dir":"/tmp/unexpected"}\n'`}}
	if _, err := badWorkDirRunner.Start(ctx, &PreparedEnv{RunID: "bad-wd-1", RepoDir: repoDir, WorkRoot: workRoot}); !errors.Is(err, security.ErrPluginFailed) {
		t.Fatalf("expected ErrPluginFailed when plugin overrides work_dir, got %v", err)
	}

	okExecRunner := &CommandRunner{Command: []string{"sh", "-c", `printf '{"protocol":"oap.plugin.v1","exit_code":0,"stdout":"out1","stderr":"err1"}\n'`}}
	var execOut, execErr bytes.Buffer
	code, err := okExecRunner.Exec(ctx, inst, ExecRequest{
		Argv:   []string{"echo", "ok"},
		Env:    []string{"FOO=bar"},
		Stdin:  strings.NewReader(strings.Repeat("b", maxCommandPluginStdinSize)),
		Stdout: &execOut,
		Stderr: &execErr,
	})
	if err != nil || code != 0 || execOut.String() != "out1" || execErr.String() != "err1" {
		t.Fatalf("unexpected okExecRunner result: code=%d err=%v out=%q errOut=%q", code, err, execOut.String(), execErr.String())
	}

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := CreateSnapshot(ctx, "canary-1", repoDir, filepath.Join(workRoot, "snaps"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snap.Cleanup() }()
	canaryInst := &Instance{RunID: "canary-1", WorkDir: snap.WorkDir, Workspace: snap, Canary: canary, Prepared: &PreparedEnv{}}
	canaryScript := `printf '{"protocol":"oap.plugin.v1","diff":"` + canary.Token() + `"}\n'`
	canaryRunner := &CommandRunner{Command: []string{"sh", "-c", canaryScript}}
	if _, err := canaryRunner.ExtractDiff(ctx, canaryInst); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak from plugin diff containing canary, got %v", err)
	}
	fallbackRunner := &CommandRunner{Command: []string{"sh", "-c", `printf '{"protocol":"oap.plugin.v1"}\n'`}}
	if patch, err := fallbackRunner.ExtractDiff(ctx, canaryInst); err != nil || len(patch) != 0 {
		t.Fatalf("expected clean snapshot fallback on empty plugin diff, got len=%d err=%v", len(patch), err)
	}
}
