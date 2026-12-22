package sandbox

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

func TestDifferentialPluginDiffAgainstGitApply(t *testing.T) {
	t.Parallel()
	repo := initEmptyGitRepo(t)

	adversarialTargets := []string{
		".mcp.json",
		"sub/.mcp.json",
		".MCP.JSON",
		".git/config",
		"sub/.git/hooks/pre-commit",
		"../outside.txt",
		"/etc/cron.d/pwn",
		`".mcp\056json"`,
		"x/../outside.txt",
		"x/..",
		"x/./../outside.txt",
		"a/.git/../outside.txt",
		"b/dir/../outside.txt",
		"x//etc/passwd",
	}
	badModes := []string{
		"120000",
		"0120000",
		"120755",
		"120644",
		"160000",
		"0160000",
		"140000",
		"104755",
	}

	var candidates []string
	// Structured adversarial corpus matching real git apply & GNU patch edge cases.
	for _, tgt := range adversarialTargets {
		candidates = append(candidates,
			fmt.Sprintf("diff --git a/ok.txt b/ok.txt\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+x\n", tgt),
			fmt.Sprintf("--- /dev/null\n+++ b/%s 2026-12-10\n@@ -0,0 +1 @@\n+x\n", tgt),
			fmt.Sprintf("--- /dev/null\n+++ \tb/%s\n@@ -0,0 +1 @@\n+x\n", tgt),
			fmt.Sprintf("--- /dev/null\n+++\tb/%s\n@@ -0,0 +1 @@\n+x\n", tgt),
			fmt.Sprintf("--- /dev/null\n+++ b/%s\r2026\n@@ -0,0 +1 @@\n+x\n", tgt),
			fmt.Sprintf("diff --git a/ok.txt b/ok.txt\nrename old ok.txt\nrename new %s\n", tgt),
			fmt.Sprintf("diff --git a/ok.txt b/ok.txt\nrename from ok.txt\nrename to %s\n", tgt),
			fmt.Sprintf("Index: a/%s\n--- /dev/null\n+++ /dev/null\n", tgt),
			fmt.Sprintf(" --- /dev/null\n +++ b/%s\n @@ -0,0 +1 @@\n +x\n", tgt),
			fmt.Sprintf("\t--- /dev/null\n\t+++ b/%s\n\t@@ -0,0 +1 @@\n\t+x\n", tgt),
			fmt.Sprintf("*** a/%s\t2026-12-10 ****\n--- b/ok.txt\t2026-12-10 +0000\n", tgt),
			fmt.Sprintf("@@ -foo,1 +bar,1 @@\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+x\n", tgt),
		)
	}
	for _, mode := range badModes {
		candidates = append(candidates,
			fmt.Sprintf("diff --git a/f b/f\nnew file mode %s\nindex 0000000..1111111\n--- /dev/null\n+++ b/f\n@@ -0,0 +1 @@\n+target\n", mode),
			fmt.Sprintf("diff --git a/f b/f\nindex 1111111..2222222 %s\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n", mode),
			fmt.Sprintf(" diff --git a/f b/f\n new file mode %s\n", mode),
		)
	}

	// Deterministic random combinations of headers, hunks, and paths (160+ total checks).
	rng := rand.New(rand.NewPCG(1337, 7331)) //nolint:gosec // deterministic differential fuzz generator (2026-12-10)
	prefixes := []string{"", " ", "\t", "X"}
	for range 64 {
		pfx := prefixes[rng.IntN(len(prefixes))]
		tgt := adversarialTargets[rng.IntN(len(adversarialTargets))]
		mode := badModes[rng.IntN(len(badModes))]
		candidates = append(candidates,
			fmt.Sprintf("%sdiff --git a/safe.txt b/%s\n%snew file mode %s\n%s--- /dev/null\n%s+++ b/%s\n", pfx, tgt, pfx, mode, pfx, pfx, tgt),
		)
	}
	candidates = append(candidates,
		"diff --git a/x b/x\nsimilarity index 100%\nrename from x\nrename to /dev/null\n",
		"diff --git a/x b/x\nsimilarity index 100%\nrename from /dev/null\nrename to x\n",
		"diff --git a/x b/x\nsimilarity index 100%\ncopy from x\ncopy to /dev/null\n",
		"diff --git a/x b/x\nsimilarity index 100%\ncopy from /dev/null\ncopy to x\n",
	)

	// Positive canonical patches must pass BOTH validatePluginDiffSafe and git apply syntax cleanly.
	validPatches := []string{
		"diff --git a/hello.txt b/hello.txt\nnew file mode 100644\nindex 0000000..e69de29\n",
		"diff --git a/q.sql b/q.sql\nindex 1111111..2222222 100644\n--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1,1 @@\n SELECT 1;\n--- /etc/passwd\n",
		"diff --git a/old.txt b/new.txt\nsimilarity index 100%\nrename from old.txt\nrename to new.txt\n",
		"--- /dev/null\n+++ b/ws.txt\n@@ -0,0 +1 @@\n+// hello \n",
		"--- /dev/null\n+++ b/mode a\n@@ -0,0 +1 @@\n+x\n",
		"diff --git a/old b/new\nold mode 100644\nnew mode 100755\nsimilarity index 100%\nrename from old\nrename to new\n",
		"diff --git a/old b/new\nold mode 100644\nnew mode 100755\nsimilarity index 100%\ncopy from old\ncopy to new\n",
		"diff --git a/a b/a\nold mode 100644\nnew mode 100755\ndissimilarity index 100%\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n",
	}

	for i, patch := range candidates {
		err := validatePluginDiffSafe(patch)
		if err == nil {
			if summary, ok := runGitApplySummary(repo, patch); ok && gitApplyOutputViolatesPolicy(summary) {
				t.Fatalf("candidate %d accepted by validator AND accepted unsafe op in git apply:\nsummary:\n%s\npatch:\n%s", i, summary, patch)
			}
			t.Fatalf("candidate %d unexpectedly accepted by validatePluginDiffSafe:\n%s", i, patch)
		}
	}

	for i, patch := range validPatches {
		if err := validatePluginDiffSafe(patch); err != nil {
			t.Fatalf("valid patch %d rejected: %v\n%s", i, err, patch)
		}
		summary, ok := runGitApplySummary(repo, patch)
		if !ok && i != 1 {
			// Note: patch 1 deletes a line from an empty repo so git apply --check semantics aren't applicable; check remaining parse cleanly.
			t.Fatalf("valid patch %d failed git apply --summary:\n%s", i, patch)
		}
		if ok && gitApplyOutputViolatesPolicy(summary) {
			t.Fatalf("valid patch %d falsely flagged by policy oracle:\nsummary:\n%s\npatch:\n%s", i, summary, patch)
		}
	}
}

func TestGitApplyOutputViolatesPolicy(t *testing.T) {
	t.Parallel()
	benign := []string{
		"1\t0\t{.mcp.json\n create {.mcp.json\n",
		"1\t0\t1 .mcp.json\n create 1 .mcp.json\n",
		"1\t0\ta{..}b\n create a{..}b\n",
		"1\t0\t\"\\\"foo .git\\\"\"\n create \"foo .git\"\n",
		"1\t0\t\"\\\".mcp.json\\\"\"\n create \".mcp.json\"\n",
		"1\t0\tfile mode 999\n create mode 100644 file mode 999\n",
		"1\t0\ta /b\n create mode 100755 a /b\n",
		"1\t0\ta => .mcp.json\n create a => .mcp.json\n",
		"1\t0\t.mcp.json (100%)\n create .mcp.json (100%)\n",
		"1\t0\t .mcp.json\n create  .mcp.json\n",
		"0\t0\tx => .git\n mode change 100644 => 100755 x => .git\n",
		"0\t0\tb/x}/y\n rename a/{.mcp.json => b/x}/y (100%)\n",
		"1\t0\tdir/{old => .mcp.json}\n create dir/{old => .mcp.json}\n",
		"1\t0\ta\tb\n create a\tb\n",
		"1\t0\tmode a\n create mode a\n",
		"0\t1\tmode a\n delete mode a\n",
		"1\t0\tmode 100644 .mcp.json\n create mode 100644 .mcp.json\n",
		"0\t1\tmode 100644 .mcp.json\n delete mode 100644 .mcp.json\n",
		"0\t0\tnew\n rename old => new (100%)\n mode change 100644 => 100755\n",
		"0\t0\tnew\n copy old => new (100%)\n mode change 100644 => 100755\n",
		"1\t1\ta\n rewrite a (100%)\n mode change 100644 => 100755\n",
	}
	for _, s := range benign {
		if gitApplyOutputViolatesPolicy(s) {
			t.Fatalf("benign git apply output flagged as policy violation:\n%s", s)
		}
	}

	unsafe := []string{
		"0\t0\tdir/.mcp.json\n rename dir/{old => .mcp.json} (100%)\n",
		"0\t0\tdir/ok\n rename dir/{.mcp.json => ok} (100%)\n",
		"0\t0\tdir/a}b\n rename dir/{.mcp.json => a}b} (100%)\n",
		"0\t0\t/etc/passwd\n rename a => /etc/passwd (100%)\n",
		"0\t0\tsub/.GIT/hooks\n create mode 100644 sub/.GIT/hooks\n",
		"1\t0\tlink\n create mode 120000 link\n",
		"0\t0\tf\n mode change 100644 => 120000 f\n",
		"0\t0\t../escape\n create ../escape\n",
		"1\t0\t/etc/passwd\n create /etc/passwd\n",
		"1\t0\tmode a\n create mode 120000 mode a\n",
		"1\t0\tmode 100644/.mcp.json\n create mode 100644/.mcp.json\n",
		"1\t0\tmode 120000 link\n1\t0\tlink\n create mode 120000 link\n",
		"0\t0\tf\n mode change 100644 => 100755\n",
		"0\t0\tnew\n rename old => new (100%)\n mode change 100644 => 120000\n",
		"0\t0\tnew\n rename old => new (100%)\n mode change 100644 => 100755\n mode change 100644 => 100755\n",
		"0\t0\tf\n mode change 100644 => 100755 \n",
	}
	for _, s := range unsafe {
		if !gitApplyOutputViolatesPolicy(s) {
			t.Fatalf("unsafe git apply output missed by policy oracle:\n%s", s)
		}
	}
}
