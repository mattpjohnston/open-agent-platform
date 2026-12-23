package security

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestExtractSafeDiffFiles(t *testing.T) {
	validDiffs := []struct {
		name      string
		diff      string
		wantFiles []string
	}{
		{
			name:      "empty_diff_returns_empty_slice",
			diff:      "",
			wantFiles: []string{},
		},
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
			wantFiles: []string{"app.go"},
		},
		{
			name: "all_allowed_regular_mode_bounds",
			diff: "diff --git a/x b/x\nnew file mode 0100000\n" +
				"diff --git a/y b/y\nnew file mode 0100777\n" +
				"diff --git a/z b/z\ndeleted file mode 100644\n",
			wantFiles: []string{"x", "y", "z"},
		},
		{
			name: "copy_and_rename_and_similarity",
			diff: "diff --git a/src.txt b/dst.txt\n" +
				"similarity index 100%\n" +
				"dissimilarity index 0%\n" +
				"rename from prev.txt\n" +
				"rename to next.txt\n" +
				"copy from src.txt\n" +
				"copy to dst.txt\n" +
				"--- a/src.txt\t2026-12-10\n" +
				"+++ b/dst.txt\t2026-12-10\n" +
				"@@ -1 +1 @@ func f()\n" +
				"-a\n" +
				"+b\n",
			wantFiles: []string{"dst.txt", "next.txt", "prev.txt", "src.txt"},
		},
		{
			name: "quoted_mixed_and_multispace_git_headers",
			diff: "diff --git \"a/dir space/one.txt\" \"b/dir space/two.txt\"\n" +
				"diff --git \"a/q 1.txt\" b/plain.txt\n" +
				"diff --git a/my dir/plain.txt \"b/q 2.txt\"\n" +
				"diff --git a/two words.txt b/two words.txt\n" +
				"diff --git foo.txt bar.txt\n" +
				"--- \"a/q 1.txt\"\n" +
				"+++ /dev/null\n",
			wantFiles: []string{"bar.txt", "dir space/one.txt", "dir space/two.txt", "foo.txt", "my dir/plain.txt", "plain.txt", "q 1.txt", "q 2.txt", "two words.txt"},
		},
		{
			name:      "two_field_index_and_high_digit_hunk_and_similarity",
			diff:      "diff --git a/num.txt b/num.txt\nindex 0123456789abcdef..ABCDEF0123456789\nsimilarity index 99%\ndissimilarity index 100%\n--- a/num.txt\n+++ b/num.txt\n@@ -9,0 +9,0 @@\n",
			wantFiles: []string{"num.txt"},
		},
		{
			name:      "unified_tab_timestamp_preserves_spaced_path_without_prefixes",
			diff:      "--- a/my file.txt\t2026-12-10\n+++ b/my file.txt\t2026-12-10\n@@ -1 +1 @@\n-a\n+b\n",
			wantFiles: []string{"my file.txt"},
		},
		{
			name:      "trailing_no_newline_marker_outside_hunk",
			diff:      "--- /dev/null\n+++ ok.txt\n@@ -0,0 +1 @@\n+x\n\\ No newline at end of file\n",
			wantFiles: []string{"ok.txt"},
		},
		{
			name:      "unified_space_timestamp_collects_prefix_and_full",
			diff:      "--- /dev/null\n+++ b/docs/note.txt 2026-12-10\n@@ -0,0 +1 @@\n+x\n",
			wantFiles: []string{"docs/note.txt", "docs/note.txt 2026-12-10"},
		},
		{
			name:      "unified_header_without_tab_matches_active_git_path",
			diff:      "diff --git a/my file.txt b/my file.txt\n--- a/my file.txt\n+++ b/my file.txt\n@@ -1 +1 @@\n-a\n+b\n",
			wantFiles: []string{"my file.txt"},
		},
		{
			name:      "a_slash_b_slash_strips_prefix_strictly_once",
			diff:      "--- a/b/secret.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-secret\n",
			wantFiles: []string{"b/secret.txt"},
		},
		{
			name:      "top_level_b_dir_no_spurious_double_entry",
			diff:      "diff --git a/b/foo.go b/b/foo.go\n--- a/b/foo.go\n+++ b/b/foo.go\n@@ -1 +1 @@\n-old\n+new\n",
			wantFiles: []string{"b/foo.go"},
		},
		{
			name: "rename_copy_do_not_strip_b_prefix",
			diff: "diff --git a/b/denied.txt b/internal/ok.txt\n" +
				"similarity index 100%\n" +
				"rename from b/denied.txt\n" +
				"rename to internal/ok.txt\n",
			wantFiles: []string{"b/denied.txt", "internal/ok.txt"},
		},
		{
			name:      "git_cstyle_octal_and_quote_escapes",
			diff:      "diff --git a/x b/x\n--- \"a/dir\\040space/a\\\"b\\070\\047\"\n+++ \"b/dir\\040space/a\\\"b\\070\\047\"\n@@ -1 +1 @@\n-old\n+new\n",
			wantFiles: []string{"dir space/a\"b8'", "x"},
		},
	}

	for _, tc := range validDiffs {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			files, err := ExtractSafeDiffFiles(tc.diff)
			if err != nil {
				t.Fatalf("expected valid diff %s to pass, got %v", tc.name, err)
			}
			if !reflect.DeepEqual(files, tc.wantFiles) {
				t.Fatalf("case %s: got files=%v, want %v", tc.name, files, tc.wantFiles)
			}
		})
	}

	invalidDiffs := []struct {
		name string
		diff string
		want error
	}{
		{"nul_byte_in_hunk", "--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+\x00\n", ErrPathDenied},
		{"truncated_hunk_eof", "--- a/a\n+++ b/a\n@@ -1,2 +1,1 @@\n a\n", ErrPathDenied},
		{"truncated_hunk_old_only", "--- a/a\n+++ b/a\n@@ -1,2 +1,1 @@\n-a\n+b", ErrPathDenied},
		{"truncated_hunk_new_only", "--- a/a\n+++ b/a\n@@ -1,1 +1,2 @@\n-a\n+b", ErrPathDenied},
		{"blank_resets_hunk_allowed", "--- a/a\n+++ b/a\n\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"blank_resets_saw_old_header", "--- a/a\n\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"diff_git_resets_hunk_allowed", "--- a/a\n+++ b/a\ndiff --git a/b b/b\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"diff_git_resets_saw_old_header", "--- a/a\ndiff --git a/b b/b\n+++ b/b\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"mode_resets_hunk_allowed", "--- a/a\n+++ b/a\nnew file mode 100644\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"mode_resets_saw_old_header", "--- a/a\nnew file mode 100644\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"index_resets_hunk_allowed", "--- a/a\n+++ b/a\nindex 1111..2222 100644\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"index_resets_saw_old_header", "--- a/a\nindex 1111..2222 100644\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"similarity_resets_hunk_allowed", "--- a/a\n+++ b/a\nsimilarity index 100%\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"similarity_resets_saw_old_header", "--- a/a\nsimilarity index 100%\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"rename_from_resets_hunk_allowed", "--- a/a\n+++ b/a\nrename from a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"rename_from_resets_saw_old_header", "--- a/a\nrename from a\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"rename_to_resets_hunk_allowed", "--- a/a\n+++ b/a\nrename to b\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"rename_to_resets_saw_old_header", "--- a/a\nrename to b\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"copy_from_resets_hunk_allowed", "--- a/a\n+++ b/a\ncopy from a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"copy_from_resets_saw_old_header", "--- a/a\ncopy from a\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"copy_to_resets_hunk_allowed", "--- a/a\n+++ b/a\ncopy to b\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"copy_to_resets_saw_old_header", "--- a/a\ncopy to b\n+++ b/a\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"old_header_resets_hunk_allowed", "--- a/a\n+++ b/a\n--- a/b\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"new_header_resets_saw_old_header", "--- a/a\n+++ b/a\n+++ b/b\n@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"truncated_hunk_next_file", "--- a/a\n+++ b/a\n@@ -1,2 +1,1 @@\ndiff --git a/b b/b\n", ErrPathDenied},
		{"extra_context_zero_rem", "--- a/a\n+++ b/a\n@@ -0,0 +1,1 @@\n \n", ErrPathDenied},
		{"extra_context_zero_new_rem", "--- a/a\n+++ b/a\n@@ -1,1 +0,0 @@\n \n", ErrPathDenied},
		{"extra_removal", "--- a/a\n+++ b/a\n@@ -0,0 +1,1 @@\n-x\n", ErrPathDenied},
		{"extra_addition", "--- a/a\n+++ b/a\n@@ -1,1 +0,0 @@\n+x\n", ErrPathDenied},
		{"malformed_hunk_line", "--- a/a\n+++ b/a\n@@ -1,1 +1,1 @@\nbadline\n", ErrPathDenied},
		{"control_in_trailing_backslash_marker", "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n\\ No newline\x01\n", ErrPathDenied},
		{"hunk_without_headers", "@@ -1 +1 @@\n-a\n+b\n", ErrPathDenied},
		{"invalid_hunk_header_missing_minus", "--- a/a\n+++ b/a\n@@ +1 +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_empty_before_close", "--- a/a\n+++ b/a\n@@ - @@\n", ErrPathDenied},
		{"invalid_hunk_header_missing_close", "--- a/a\n+++ b/a\n@@ -1 +1\n", ErrPathDenied},
		{"invalid_hunk_header_suffix", "--- a/a\n+++ b/a\n@@ -1 +1 @@trailing\n", ErrPathDenied},
		{"invalid_hunk_header_missing_plus", "--- a/a\n+++ b/a\n@@ -1 1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_empty_start", "--- a/a\n+++ b/a\n@@ - +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_empty_start_with_comma", "--- a/a\n+++ b/a\n@@ -,1 +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_bad_start", "--- a/a\n+++ b/a\n@@ -x,1 +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_overflow", "--- a/a\n+++ b/a\n@@ -999999999999999999999 +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_empty_count", "--- a/a\n+++ b/a\n@@ -1, +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_nondigit_low", "--- a/a\n+++ b/a\n@@ -1,/ +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_nondigit_high", "--- a/a\n+++ b/a\n@@ -1,: +1 @@\n", ErrPathDenied},
		{"invalid_hunk_header_bad_new", "--- a/a\n+++ b/a\n@@ -1 +x @@\n", ErrPathDenied},
		{"git_binary_patch", "GIT binary patch\nliteral 1\n", ErrPathDenied},
		{"binary_files_header", "Binary files a/x and b/y differ\n", ErrPathDenied},
		{"mode_symlink", "diff --git a/l b/l\nnew file mode 120000\n", ErrSymlinkEscape},
		{"mode_gitlink", "diff --git a/m b/m\nnew file mode 160000\n", ErrSymlinkEscape},
		{"mode_suid", "diff --git a/s b/s\nnew file mode 104755\n", ErrSymlinkEscape},
		{"mode_nondigit", "new file mode 100800\n", ErrSymlinkEscape},
		{"mode_below_zero", "new file mode 100/00\n", ErrSymlinkEscape},
		{"mode_overflow", "new file mode 77777777777777777777\n", ErrSymlinkEscape},
		{"mode_empty", "new file mode \n", ErrSymlinkEscape},
		{"mode_control", "new file mode 100644\x01\n", ErrSymlinkEscape},
		{"index_one_field", "index \n", ErrPathDenied},
		{"index_bad_mode", "index 1111..2222 120000\n", ErrSymlinkEscape},
		{"index_extra_fields", "index 1111..2222 100644 extra\n", ErrSymlinkEscape},
		{"index_missing_dots", "index 11112222\n", ErrPathDenied},
		{"index_below_zero", "index 111/..2222\n", ErrPathDenied},
		{"index_above_nine", "index 111:..2222\n", ErrPathDenied},
		{"index_below_lower_a", "index 111`..2222\n", ErrPathDenied},
		{"index_above_lower_f", "index 111g..2222\n", ErrPathDenied},
		{"index_below_upper_a", "index 111@..2222\n", ErrPathDenied},
		{"index_above_upper_f", "index 111G..2222\n", ErrPathDenied},
		{"similarity_over_100", "similarity index 101%\n", ErrPathDenied},
		{"dissimilarity_over_100", "dissimilarity index 101%\n", ErrPathDenied},
		{"similarity_no_percent", "similarity index 50\n", ErrPathDenied},
		{"similarity_empty_pct", "similarity index %\n", ErrPathDenied},
		{"similarity_ctrl", "dissimilarity index 50\x01%\n", ErrPathDenied},
		{"rename_from_git", "rename from .git/config\n", ErrPathDenied},
		{"rename_to_mcp", "rename to .mcp.json\n", ErrPathDenied},
		{"copy_from_git", "copy from .git/config\n", ErrPathDenied},
		{"copy_to_mcp", "copy to .mcp.json\n", ErrPathDenied},
		{"rename_from_dev_null", "rename from /dev/null\n", ErrPathDenied},
		{"rename_to_dev_null", "rename to /dev/null\n", ErrPathDenied},
		{"copy_from_dev_null", "copy from /dev/null\n", ErrPathDenied},
		{"copy_to_dev_null", "copy to /dev/null\n", ErrPathDenied},
		{"diff_git_dev_null", "diff --git /dev/null b/ok.txt\n", ErrPathDenied},
		{"diff_git_ctrl", "diff --git a/ok\x01 b/ok\n", ErrPathDenied},
		{"diff_git_del", "diff --git a/ok\x7f b/ok\n", ErrPathDenied},
		{"diff_git_empty", "diff --git   \n", ErrPathDenied},
		{"diff_git_quoted_unterminated", "diff --git \"a/ok b/ok\n", ErrPathDenied},
		{"diff_git_quoted_missing_second", "diff --git \"a/ok\"   \n", ErrPathDenied},
		{"diff_git_quoted_bad_second_quote", "diff --git \"a/ok\" \"b/ok\n", ErrPathDenied},
		{"diff_git_quoted_second_extra", "diff --git \"a/ok\" \"b/ok\" extra\n", ErrPathDenied},
		{"diff_git_quoted_first_forbidden", "diff --git \"a/.mcp.json\" b/ok.txt\n", ErrPathDenied},
		{"diff_git_quoted_second_forbidden", "diff --git \"a/ok.txt\" \"b/.git/x\"\n", ErrPathDenied},
		{"diff_git_mixed_first_forbidden", "diff --git a/my dir/.mcp.json \"b/ok.txt\"\n", ErrPathDenied},
		{"diff_git_mixed_second_forbidden", "diff --git a/my dir/ok.txt \"b/.mcp.json\"\n", ErrPathDenied},
		{"diff_git_mixed_trailing_extra", "diff --git a/my dir/ok.txt \"b/ok.txt\" extra\n", ErrPathDenied},
		{"diff_git_spaced_first_forbidden", "diff --git a/.mcp.json/dir x b/ok.txt\n", ErrPathDenied},
		{"diff_git_spaced_second_forbidden", "diff --git a/ok.txt b/.git/hooks x\n", ErrPathDenied},
		{"diff_git_single_token", "diff --git onlyone\n", ErrPathDenied},
		{"diff_git_extra_token", "diff --git x y extra\n", ErrPathDenied},
		{"diff_git_simple_second_forbidden", "diff --git ok.txt .mcp.json\n", ErrPathDenied},
		{"unified_ctrl", "--- a/ok\x01\n", ErrPathDenied},
		{"unified_del", "+++ b/ok\x7f\n", ErrPathDenied},
		{"unified_del_after_tab", "+++ b/ok.txt\t2026-12-10\x7f\n", ErrPathDenied},
		{"unified_ctrl_after_tab", "+++ b/ok.txt\t2026-12-10\x01\n", ErrPathDenied},
		{"unified_empty", "+++   \n", ErrPathDenied},
		{"unified_quoted_empty", "+++ \"\"\n", ErrPathDenied},
		{"unified_quoted_bad", "+++ \"b/unterminated\n", ErrPathDenied},
		{"unified_quoted_bad_old", "--- \"a/unterminated\n", ErrPathDenied},
		{"unified_quoted_forbidden", "+++ \"b/.mcp.json\"\n", ErrPathDenied},
		{"unified_backslash", "+++ b\\ok\n", ErrPathDenied},
		{"unified_embedded_quote", "+++ a\"b\n", ErrPathDenied},
		{"unified_bad_cquote_escape", "+++ \"b/\\q\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_a", "+++ \"b/foo\\abar\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_b", "+++ \"b/foo\\bbar\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_f", "+++ \"b/foo\\fbar\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_n", "+++ \"b/foo\\nbar\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_r", "+++ \"b/foo\\rbar\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_t", "+++ \"b/foo\\tbar\"\n", ErrPathDenied},
		{"unified_quoted_ctrl_v", "+++ \"b/foo\\vbar\"\n", ErrPathDenied},
		{"unified_quoted_backslash_inside", "+++ \"b/foo\\\\bar\"\n", ErrPathDenied},
		{"unified_prefix_traversal", "+++ b/.git 2026-12-10\n", ErrPathDenied},
		{"unified_prefix_dotdot", "+++ b/sub/.. 2026-12-10\n", ErrPathDenied},
		{"unified_active_git_prefix_traversal", "diff --git \"a/.git x\" \"b/.git x\"\n+++ b/.git x\n", ErrPathDenied},
		{"p1_arbitrary_prefix_spoof_unified", "--- /dev/null\n+++ internal/.github/workflows/pwn.yml\n@@ -0,0 +1 @@\n+name: pwn\n", ErrPathDenied},
		{"p1_arbitrary_prefix_spoof_git", "diff --git internal/.github/workflows/pwn.yml internal/.github/workflows/pwn.yml\n", ErrPathDenied},
		{"unquoted_trailing_space_unified", "--- /dev/null\n+++ b/internal/ok.txt   \n@@ -0,0 +1 @@\n+x\n", ErrPathDenied},
		{"unquoted_trailing_space_rename", "rename from b/ok.txt   \n", ErrPathDenied},
		{"p0_x2f_bypass_unified", "--- /dev/null\n+++ \"b\\x2finternal\\x2fok.txt\"/.github/workflows/pwn.yml\n@@ -0,0 +1 @@\n+name: pwn\n", ErrPathDenied},
		{"p0_x2f_bypass_rename", "rename to \"internal\\x2fok.txt\"\n", ErrPathDenied},
		{"p0_unicode_escape_reject", "+++ \"b/internal\\u002fok.txt\"\n", ErrPathDenied},
		{"p0_post_quote_trailing_slash", "+++ \"b/internal/ok.txt\"/.github/workflows/pwn.yml\n", ErrPathDenied},
		{"p0_diff_git_no_space_after_quote", "diff --git \"a/ok.txt\"\"b/ok.txt\"\n", ErrPathDenied},
		{"git_cstyle_short_octal", "+++ \"b/x\\05\"\n", ErrPathDenied},
		{"git_cstyle_octal_over_377", "+++ \"b/x\\400\"\n", ErrPathDenied},
		{"git_cstyle_octal_d1_low", "+++ \"b/x\\0/0\"\n", ErrPathDenied},
		{"git_cstyle_octal_d1_high", "+++ \"b/x\\080\"\n", ErrPathDenied},
		{"git_cstyle_octal_d2_low", "+++ \"b/x\\00/\"\n", ErrPathDenied},
		{"git_cstyle_octal_d2_high", "+++ \"b/x\\008\"\n", ErrPathDenied},
		{"double_slash_p1_abs", "--- /dev/null\n+++ x//etc/passwd\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"root_dot_path", "--- /dev/null\n+++ a/.\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"leading_dotdot_clean", "--- /dev/null\n+++ ..\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"dotdot_p1_escape", "--- /dev/null\n+++ x/../foo\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"dotdot_p1_root", "--- /dev/null\n+++ x/..\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"dotdot_p1_dot_prefix", "--- /dev/null\n+++ x/./../foo\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"dotdot_git_canceled", "--- /dev/null\n+++ a/.git/../foo\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"dotdot_b_canceled", "--- /dev/null\n+++ b/dir/../foo\n@@ -0,0 +1 @@\n+pwn\n", ErrPathDenied},
		{"unsupported_header", "Subject: bogus patch header\n", ErrPathDenied},
	}

	for _, tc := range invalidDiffs {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := ExtractSafeDiffFiles(tc.diff); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v for %s, got %v", tc.want, tc.name, err)
			}
		})
	}

	// Verify C0 control boundary helper directly.
	if HasASCIIControlBytes("clean ASCII 123") {
		t.Fatal("expected normal ASCII to have no control bytes")
	}
	for _, s := range []string{"a\x00b", "a\x1fb", "a\x7fb", "\nb"} {
		if !HasASCIIControlBytes(s) {
			t.Fatalf("expected control byte detection for %q", s)
		}
	}

	// Verify internal unquoteGitCStyle and helper boundary invariants directly.
	for _, bad := range []string{"", `"`, `abc`, `"abc`, `abc"`, `"a"b"`, `"a\`} {
		if _, err := unquoteGitCStyle(bad); !errors.Is(err, ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for malformed unquoteGitCStyle(%q), got %v", bad, err)
		}
	}
	if _, _, _, ok := splitQuotedOrSimplePair(""); ok {
		t.Fatal("expected splitQuotedOrSimplePair empty string to return ok=false")
	}
	if _, _, _, ok := splitQuotedOrSimplePair("single"); ok {
		t.Fatal("expected splitQuotedOrSimplePair single token to return ok=false")
	}
	if _, _, ok := readDiffToken(""); ok {
		t.Fatal("expected readDiffToken empty string to return ok=false")
	}
	if _, _, ok := readDiffToken(`"unterminated`); ok {
		t.Fatal("expected readDiffToken unterminated quote to return ok=false")
	}
	if tok, rem, ok := readDiffToken("alpha beta"); !ok || tok != "alpha" || rem != " beta" {
		t.Fatalf("unexpected readDiffToken space split: tok=%q rem=%q ok=%v", tok, rem, ok)
	}
	if tok, rem, ok := readDiffToken("solo"); !ok || tok != "solo" || rem != "" {
		t.Fatalf("unexpected readDiffToken solo: tok=%q rem=%q ok=%v", tok, rem, ok)
	}
	if isValidGitIndexHeader("not-index 11..22") {
		t.Fatal("expected non-index line rejected by isValidGitIndexHeader")
	}
	if isValidGitIndexHeader("index 11..22\x01") {
		t.Fatal("expected control byte rejected by isValidGitIndexHeader")
	}
	if isValidSimilarityHeader("other index 50%") {
		t.Fatal("expected non-similarity line rejected by isValidSimilarityHeader")
	}
	if strings.TrimSpace("x") == "" {
		t.Fatal("unreachable sanity")
	}
}
