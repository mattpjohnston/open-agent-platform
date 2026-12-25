package guidance_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/open-agent-platform/internal/guidance"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHierarchicalGuidanceSkillsChecksAndMCPNarrowing(t *testing.T) {
	repo := t.TempDir()
	userSkills := t.TempDir()

	writeFile(t, filepath.Join(repo, "AGENTS.md"), "Root repo instructions.\n")
	writeFile(t, filepath.Join(repo, "CLAUDE.md"), "Should not be loaded because AGENTS.md exists in root.\n")
	writeFile(t, filepath.Join(repo, "pkg", "CLAUDE.md"), "Subtree CLAUDE.md fallback.\n")
	writeFile(t, filepath.Join(repo, "pkg", "sub", "AGENTS.md"), "---\nglobs:\n  - \"**/*.go\"\n---\nGo-only subtree instructions.\n")

	writeFile(t, filepath.Join(repo, ".agents", "skills", "go-safety", "SKILL.md"), `---
name: go-safety
description: Go safety rules
globs:
  - "**/*.go"
mcp_servers:
  - github
  - rogue-unlisted
allowed_tools:
  - read
---
Always check errors in Go.
`)
	writeFile(t, filepath.Join(repo, ".agents", "skills", "pinned-only", "SKILL.md"), `---
name: pinned-only
description: Triggered only when pinned
mcp_servers:
  - linear
---
Follow pinned checklist.
`)
	writeFile(t, filepath.Join(repo, ".agents", "skills", "unused-rust", "SKILL.md"), `---
name: unused-rust
globs:
  - "**/*.rs"
---
Rust rules.
`)
	writeFile(t, filepath.Join(userSkills, "host-helper", "SKILL.md"), `---
name: host-helper
always_apply: true
---
Host user always-apply guidance.
`)

	writeFile(t, filepath.Join(repo, ".agents", "checks", "sec-go.md"), `---
name: sec-go
description: Go security check
globs:
  - "pkg/**/*.go"
severity: high
---
Verify all errors are handled without leaking secrets.
`)
	writeFile(t, filepath.Join(repo, ".agents", "checks", "global.md"), `---
name: global-check
severity: medium
---
Ensure no debug statements remain.
`)
	writeFile(t, filepath.Join(repo, ".agents", "checks", "rust-only.md"), `---
name: rust-only
globs:
  - "**/*.rs"
severity: low
---
Check unsafe blocks.
`)

	b, err := guidance.Load(guidance.LoadOptions{
		RepoRoot:      repo,
		TargetDir:     "pkg/sub",
		TouchedPaths:  []string{"pkg/sub/handler.go"},
		PinnedSkills:  []string{"pinned-only"},
		UserSkillsDir: userSkills,
		Backstop:      security.NewSecretBackstop(),
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if len(b.Docs) != 3 {
		t.Fatalf("expected 3 hierarchical docs (root AGENTS.md, pkg/CLAUDE.md, pkg/sub/AGENTS.md), got %d: %+v", len(b.Docs), b.Docs)
	}
	if b.Docs[0].Path != "AGENTS.md" || b.Docs[0].Source != "agents_md" {
		t.Fatalf("expected root AGENTS.md first, got %+v", b.Docs[0])
	}
	if b.Docs[1].Path != "pkg/CLAUDE.md" || b.Docs[1].Source != "claude_md" {
		t.Fatalf("expected pkg/CLAUDE.md fallback second, got %+v", b.Docs[1])
	}
	if b.Docs[2].Path != "pkg/sub/AGENTS.md" {
		t.Fatalf("expected pkg/sub/AGENTS.md third, got %+v", b.Docs[2])
	}

	// Active skills: pinned-only (pinned), host-helper (always_apply), go-safety (glob). unused-rust excluded.
	if len(b.ActiveSkills) != 3 {
		t.Fatalf("expected 3 active skills, got %d: %+v", len(b.ActiveSkills), b.ActiveSkills)
	}
	if b.ActiveSkills[0].Name != "pinned-only" || !b.ActiveSkills[0].Pinned {
		t.Fatalf("expected pinned-only skill first, got %+v", b.ActiveSkills[0])
	}
	if b.ActiveSkills[1].Name != "host-helper" || !b.ActiveSkills[1].AlwaysApply {
		t.Fatalf("expected host-helper always_apply second, got %+v", b.ActiveSkills[1])
	}
	if b.ActiveSkills[2].Name != "go-safety" {
		t.Fatalf("expected go-safety glob skill third, got %+v", b.ActiveSkills[2])
	}

	// Available skills should not dump body content.
	if len(b.AvailableSkills) != 4 {
		t.Fatalf("expected 4 available skills, got %d", len(b.AvailableSkills))
	}
	for _, sk := range b.AvailableSkills {
		if sk.Content != "" {
			t.Fatalf("expected available skill metadata %q to omit body content", sk.Name)
		}
	}

	// Matched checks: global-check + sec-go (NOT rust-only).
	if len(b.Checks) != 3 || len(b.MatchedChecks) != 2 {
		t.Fatalf("expected 3 checks and 2 matched checks, got checks=%d matched=%d (%+v)", len(b.Checks), len(b.MatchedChecks), b.MatchedChecks)
	}

	// Tail formatting is deterministic and starts with [guidance].
	tail1 := guidance.FormatGuidanceTail(b)
	tail2 := guidance.FormatGuidanceTail(b)
	if tail1 != tail2 || !strings.HasPrefix(tail1, "[guidance]\n") {
		t.Fatalf("unexpected guidance tail: %q", tail1)
	}
	if !strings.Contains(tail1, "Follow pinned checklist.") || strings.Contains(tail1, "Rust rules.") {
		t.Fatalf("tail block included/omitted wrong skills:\n%s", tail1)
	}

	// MCP narrowing: effective ⊆ hostAllowlist, rogue-unlisted strictly excluded!
	effectiveMCP := guidance.FilterAllowedMCPServers([]string{"github", "postgres", "linear"}, b.ActiveSkills)
	if len(effectiveMCP) != 2 || effectiveMCP[0] != "github" || effectiveMCP[1] != "linear" {
		t.Fatalf("expected narrowed MCP allowlist [github linear], got %+v", effectiveMCP)
	}
	// Empty host allowlist ALWAYS returns empty regardless of skill requests.
	if got := guidance.FilterAllowedMCPServers(nil, b.ActiveSkills); len(got) != 0 {
		t.Fatalf("expected empty effective MCP list when host allowlist is empty, got %+v", got)
	}
}

func TestGuidanceSecurityRejectsMCPJSONSymlinksCanaryAndRedactsSecrets(t *testing.T) {
	t.Run("reject_repo_mcp_json", func(t *testing.T) {
		repo := t.TempDir()
		writeFile(t, filepath.Join(repo, "AGENTS.md"), "hello")
		writeFile(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers":{}}`)
		_, err := guidance.Load(guidance.LoadOptions{RepoRoot: repo})
		if !errors.Is(err, security.ErrMCPDenied) {
			t.Fatalf("expected ErrMCPDenied when .mcp.json exists, got %v", err)
		}
	})

	t.Run("reject_symlink_escape_in_skill", func(t *testing.T) {
		repo := t.TempDir()
		outside := filepath.Join(t.TempDir(), "secret.md")
		writeFile(t, outside, "outside content")
		skillDir := filepath.Join(repo, ".agents", "skills", "evil")
		if err := os.MkdirAll(skillDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(skillDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		_, err := guidance.Load(guidance.LoadOptions{RepoRoot: repo})
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlinked SKILL.md, got %v", err)
		}
	})

	t.Run("reject_symlink_in_checks", func(t *testing.T) {
		repo := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.md")
		writeFile(t, outside, "check")
		checksDir := filepath.Join(repo, ".agents", "checks")
		if err := os.MkdirAll(checksDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(checksDir, "escape.md")); err != nil {
			t.Fatal(err)
		}
		_, err := guidance.DiscoverChecks(repo, nil, nil)
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlinked check, got %v", err)
		}
	})

	t.Run("canary_blocks_fail_closed_and_secrets_redacted", func(t *testing.T) {
		repo := t.TempDir()
		fakeKey := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
		writeFile(t, filepath.Join(repo, "AGENTS.md"), "Do not expose "+fakeKey+" in code.\n")
		b, err := guidance.Load(guidance.LoadOptions{RepoRoot: repo})
		if err != nil {
			t.Fatalf("expected secret redaction not failure, got %v", err)
		}
		if !b.Redacted || strings.Contains(b.Docs[0].Content, fakeKey) || !strings.Contains(b.Docs[0].Content, "[REDACTED]") {
			t.Fatalf("expected secret redacted cleanly, got doc=%+v", b.Docs[0])
		}

		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(repo, "AGENTS.md"), "Leak "+canary.Token())
		_, err = guidance.Load(guidance.LoadOptions{RepoRoot: repo, Canary: canary})
		if !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("expected ErrCanaryLeak, got %v", err)
		}
	})

	t.Run("byte_cap_and_total_budget", func(t *testing.T) {
		repo := t.TempDir()
		writeFile(t, filepath.Join(repo, "AGENTS.md"), strings.Repeat("a", 500))
		writeFile(t, filepath.Join(repo, "sub", "AGENTS.md"), strings.Repeat("b", 500))
		b, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:      repo,
			TargetDir:     "sub",
			MaxFileBytes:  200,
			MaxTotalBytes: 300,
		})
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if b.TotalBytes > 300 {
			t.Fatalf("expected TotalBytes <= 300, got %d", b.TotalBytes)
		}
		if len(b.Docs) != 2 || !b.Docs[0].Truncated || !b.Docs[1].Truncated {
			t.Fatalf("expected both docs truncated to budget, got %+v", b.Docs)
		}
	})

	t.Run("discover_checks_rejects_root_and_nested_agents_mcp_json", func(t *testing.T) {
		repoRootMCP := t.TempDir()
		writeFile(t, filepath.Join(repoRootMCP, ".mcp.json"), `{}`)
		writeFile(t, filepath.Join(repoRootMCP, ".agents", "checks", "c.md"), "check body")
		if _, err := guidance.DiscoverChecks(repoRootMCP, nil, nil); !errors.Is(err, security.ErrMCPDenied) {
			t.Fatalf("expected DiscoverChecks to reject root .mcp.json, got %v", err)
		}

		repoNestedMCP := t.TempDir()
		writeFile(t, filepath.Join(repoNestedMCP, ".agents", "skills", ".hidden", ".mcp.json"), `{}`)
		if _, err := guidance.Load(guidance.LoadOptions{RepoRoot: repoNestedMCP}); !errors.Is(err, security.ErrMCPDenied) {
			t.Fatalf("expected Load to reject nested .agents/skills/.hidden/.mcp.json, got %v", err)
		}
	})

	t.Run("multibyte_utf8_truncation_preserves_valid_utf8", func(t *testing.T) {
		repo := t.TempDir()
		// Each 'é' is 2 bytes; 10 bytes = 5 runes, cap at 9 bytes must back up to 8 bytes (valid UTF-8).
		writeFile(t, filepath.Join(repo, "AGENTS.md"), strings.Repeat("é", 10))
		b, err := guidance.Load(guidance.LoadOptions{RepoRoot: repo, MaxFileBytes: 9})
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if !b.Docs[0].Truncated || !utf8.ValidString(b.Docs[0].Content) || len(b.Docs[0].Content) != 8 {
			t.Fatalf("expected valid 8-byte truncated UTF-8, got len=%d valid=%v", len(b.Docs[0].Content), utf8.ValidString(b.Docs[0].Content))
		}
	})

	t.Run("pinned_skills_scanned_before_lowercasing", func(t *testing.T) {
		repo := t.TempDir()
		awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
		if _, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repo,
			PinnedSkills: []string{awsKey},
		}); !errors.Is(err, security.ErrSecretDetected) {
			t.Fatalf("expected ErrSecretDetected for uppercase AWS key in PinnedSkills, got %v", err)
		}
	})

	t.Run("exhausted_total_budget_still_retains_active_skills_for_mcp_narrowing", func(t *testing.T) {
		repo := t.TempDir()
		writeFile(t, filepath.Join(repo, "AGENTS.md"), strings.Repeat("x", 200))
		writeFile(t, filepath.Join(repo, ".agents", "skills", "narrow", "SKILL.md"), "---\nname: narrow\nalways_apply: true\nmcp_servers:\n  - github\n---\nSkill body.\n")
		b, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:      repo,
			MaxFileBytes:  200,
			MaxTotalBytes: 150,
		})
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if len(b.ActiveSkills) != 1 || !b.ActiveSkills[0].Truncated {
			t.Fatalf("expected active skill retained (truncated) despite exhausted total budget, got %+v", b.ActiveSkills)
		}
		eff := guidance.FilterAllowedMCPServers([]string{"github", "postgres"}, b.ActiveSkills)
		if len(eff) != 1 || eff[0] != "github" {
			t.Fatalf("expected MCP narrowing preserved when total budget exhausted, got %+v", eff)
		}
	})

	t.Run("boundary_straddling_canary_and_secret_scanned_before_truncation", func(t *testing.T) {
		const maxBytes = 256
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		// Place both a 43-byte runtime canary and a 43-byte ghp_ secret strictly straddling
		// [maxBytes-12 .. maxBytes+31] across AGENTS.md, SKILL.md, and .agents/checks/*.md.
		ghpSecret := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abc" // 43 bytes
		secretPrefix := ghpSecret[:12]                                  // "ghp_AbCdEfGh"

		buildStraddling := func(header, payload string) string {
			padLen := maxBytes - 12 - len(header)
			if padLen < 2 {
				t.Fatalf("header too long (%d) for maxBytes=%d", len(header), maxBytes)
			}
			// End padding with a space delimiter so token-boundary secret patterns (e.g. ghp_)
			// start cleanly at exact offset maxBytes-12.
			return header + strings.Repeat("a", padLen-1) + " " + payload + " trailing-content-after-boundary\n"
		}

		// 1. AGENTS.md: canary straddling maxBytes MUST fail closed with ErrCanaryLeak.
		repoCanaryDoc := t.TempDir()
		writeFile(t, filepath.Join(repoCanaryDoc, "AGENTS.md"), buildStraddling("", canary.Token()))
		if _, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repoCanaryDoc,
			MaxFileBytes: maxBytes,
			Canary:       canary,
		}); !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("AGENTS.md boundary-straddling canary: expected ErrCanaryLeak, got %v", err)
		}

		// 2. AGENTS.md: ghp_ secret straddling maxBytes MUST be redacted with ZERO partial prefix leaked.
		repoSecretDoc := t.TempDir()
		writeFile(t, filepath.Join(repoSecretDoc, "AGENTS.md"), buildStraddling("", ghpSecret))
		bDoc, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repoSecretDoc,
			MaxFileBytes: maxBytes,
		})
		if err != nil {
			t.Fatalf("AGENTS.md boundary-straddling secret: unexpected err %v", err)
		}
		if len(bDoc.Docs) != 1 || !bDoc.Redacted || !bDoc.Docs[0].Redacted || !bDoc.Docs[0].Truncated {
			t.Fatalf("expected redacted+truncated AGENTS.md doc, got bundle.Redacted=%v docs=%+v", bDoc.Redacted, bDoc.Docs)
		}
		if strings.Contains(bDoc.Docs[0].Content, secretPrefix) || strings.Contains(bDoc.Docs[0].Content, "ghp_") || !strings.Contains(bDoc.Docs[0].Content, "[REDACTED]") {
			t.Fatalf("partial secret prefix leaked or not redacted in AGENTS.md: %q", bDoc.Docs[0].Content)
		}

		// 3. SKILL.md: canary straddling maxBytes fails closed; ghp_ secret straddling maxBytes redacted cleanly.
		skillHeader := "---\nname: boundary-skill\nalways_apply: true\n---\n"
		repoCanarySkill := t.TempDir()
		writeFile(t, filepath.Join(repoCanarySkill, ".agents", "skills", "boundary-skill", "SKILL.md"), buildStraddling(skillHeader, canary.Token()))
		if _, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repoCanarySkill,
			MaxFileBytes: maxBytes,
			Canary:       canary,
		}); !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("SKILL.md boundary-straddling canary: expected ErrCanaryLeak, got %v", err)
		}

		repoSecretSkill := t.TempDir()
		writeFile(t, filepath.Join(repoSecretSkill, ".agents", "skills", "boundary-skill", "SKILL.md"), buildStraddling(skillHeader, ghpSecret))
		bSkill, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repoSecretSkill,
			MaxFileBytes: maxBytes,
		})
		if err != nil {
			t.Fatalf("SKILL.md boundary-straddling secret: unexpected err %v", err)
		}
		if len(bSkill.ActiveSkills) != 1 || !bSkill.Redacted || !bSkill.ActiveSkills[0].Redacted {
			t.Fatalf("expected redacted SKILL.md, got bundle.Redacted=%v skills=%+v", bSkill.Redacted, bSkill.ActiveSkills)
		}
		if strings.Contains(bSkill.ActiveSkills[0].Content, secretPrefix) || strings.Contains(bSkill.ActiveSkills[0].Content, "ghp_") || !strings.Contains(bSkill.ActiveSkills[0].Content, "[REDACTED]") {
			t.Fatalf("partial secret prefix leaked or not redacted in SKILL.md: %q", bSkill.ActiveSkills[0].Content)
		}

		// 4. .agents/checks/*.md: canary straddling maxBytes fails closed; ghp_ secret straddling maxBytes redacted cleanly.
		checkHeader := "---\nname: boundary-check\nseverity: high\n---\n"
		repoCanaryCheck := t.TempDir()
		writeFile(t, filepath.Join(repoCanaryCheck, ".agents", "checks", "boundary.md"), buildStraddling(checkHeader, canary.Token()))
		if _, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repoCanaryCheck,
			MaxFileBytes: maxBytes,
			Canary:       canary,
		}); !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("check boundary-straddling canary: expected ErrCanaryLeak, got %v", err)
		}

		repoSecretCheck := t.TempDir()
		writeFile(t, filepath.Join(repoSecretCheck, ".agents", "checks", "boundary.md"), buildStraddling(checkHeader, ghpSecret))
		bChk, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repoSecretCheck,
			MaxFileBytes: maxBytes,
		})
		if err != nil {
			t.Fatalf("check boundary-straddling secret: unexpected err %v", err)
		}
		if len(bChk.Checks) != 1 || !bChk.Redacted || !bChk.Checks[0].Redacted {
			t.Fatalf("expected redacted check doc, got bundle.Redacted=%v checks=%+v", bChk.Redacted, bChk.Checks)
		}
		if strings.Contains(bChk.Checks[0].Prompt, secretPrefix) || strings.Contains(bChk.Checks[0].Prompt, "ghp_") || !strings.Contains(bChk.Checks[0].Prompt, "[REDACTED]") {
			t.Fatalf("partial secret prefix leaked or not redacted in check prompt: %q", bChk.Checks[0].Prompt)
		}

		// 5. DiscoverChecks at DefaultMaxFileBytes (64 KiB): boundary-straddling canary & secret.
		defaultPadLen := guidance.DefaultMaxFileBytes - 12 - len(checkHeader)
		repoDefaultCanary := t.TempDir()
		writeFile(t, filepath.Join(repoDefaultCanary, ".agents", "checks", "big.md"), checkHeader+strings.Repeat("x", defaultPadLen-1)+" "+canary.Token()+" end\n")
		if _, err := guidance.DiscoverChecks(repoDefaultCanary, nil, canary); !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("DiscoverChecks 64KiB boundary-straddling canary: expected ErrCanaryLeak, got %v", err)
		}
		repoDefaultSecret := t.TempDir()
		writeFile(t, filepath.Join(repoDefaultSecret, ".agents", "checks", "big.md"), checkHeader+strings.Repeat("x", defaultPadLen-1)+" "+ghpSecret+" end\n")
		bigChecks, err := guidance.DiscoverChecks(repoDefaultSecret, nil, nil)
		if err != nil {
			t.Fatalf("DiscoverChecks 64KiB boundary-straddling secret failed: %v", err)
		}
		if len(bigChecks) != 1 || !bigChecks[0].Redacted || strings.Contains(bigChecks[0].Prompt, secretPrefix) || strings.Contains(bigChecks[0].Prompt, "ghp_") || !strings.Contains(bigChecks[0].Prompt, "[REDACTED]") {
			t.Fatalf("DiscoverChecks 64KiB secret leaked or not redacted: redacted=%v len=%d", bigChecks[0].Redacted, len(bigChecks[0].Prompt))
		}

		// 6. Bare secret in YAML frontmatter scalar field ("description: ghp_...") redacts cleanly without breaking YAML decode.
		repoFMSecret := t.TempDir()
		writeFile(t, filepath.Join(repoFMSecret, ".agents", "skills", "fm-sec", "SKILL.md"), "---\nname: fm-sec\ndescription: "+ghpSecret+"\nalways_apply: true\n---\nBody ok.\n")
		bFM, err := guidance.Load(guidance.LoadOptions{RepoRoot: repoFMSecret})
		if err != nil {
			t.Fatalf("bare secret in YAML frontmatter failed to parse: %v", err)
		}
		if len(bFM.ActiveSkills) != 1 || !bFM.ActiveSkills[0].Redacted || bFM.ActiveSkills[0].Description != "[REDACTED]" {
			t.Fatalf("expected bare frontmatter secret redacted to [REDACTED], got %+v", bFM.ActiveSkills)
		}
	})
}

func TestGuidanceTouchedSymlinkAndENOTDIRGracefulWhileFilesFailClosed(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "AGENTS.md"), "ROOT_SAFE_GUIDANCE\n")
	writeFile(t, filepath.Join(repo, "README.md"), "# readme\n")
	writeFile(t, filepath.Join(repo, "packages", "shared", "app.tsx"), "export {};\n")
	writeFile(t, filepath.Join(repo, "packages", "AGENTS.md"), "PACKAGES_PARENT_GUIDANCE\n")
	if err := os.Symlink(filepath.Join(repo, "packages", "shared"), filepath.Join(repo, "packages", "ui")); err != nil {
		t.Fatal(err)
	}

	// (a) Symlinked parent directory inside repo + (b) ENOTDIR path "README.md/foo.go" load safely across repeated calls.
	for i := 0; i < 2; i++ {
		b, err := guidance.Load(guidance.LoadOptions{
			RepoRoot:     repo,
			TouchedPaths: []string{"packages/ui/app.tsx", "README.md/foo.go"},
		})
		if err != nil {
			t.Fatalf("pass %d: expected graceful load for symlinked parent dir and ENOTDIR, got %v", i, err)
		}
		if len(b.Docs) != 2 || b.Docs[0].Path != "AGENTS.md" || b.Docs[1].Path != "packages/AGENTS.md" {
			t.Fatalf("pass %d: expected root and packages guidance docs, got %+v", i, b.Docs)
		}
	}

	// (c) Symlinked AGENTS.md, symlinked .agents/skills/x/SKILL.md, and .mcp.json MUST still fail closed!
	t.Run("symlinked_agents_md_fails_closed", func(t *testing.T) {
		r := t.TempDir()
		ext := filepath.Join(t.TempDir(), "ext.md")
		writeFile(t, ext, "external")
		if err := os.Symlink(ext, filepath.Join(r, "AGENTS.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := guidance.Load(guidance.LoadOptions{RepoRoot: r}); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlinked AGENTS.md, got %v", err)
		}
	})
	t.Run("symlinked_skill_fails_closed", func(t *testing.T) {
		r := t.TempDir()
		ext := filepath.Join(t.TempDir(), "ext.md")
		writeFile(t, ext, "external")
		skDir := filepath.Join(r, ".agents", "skills", "x")
		if err := os.MkdirAll(skDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ext, filepath.Join(skDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := guidance.Load(guidance.LoadOptions{RepoRoot: r}); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlinked SKILL.md, got %v", err)
		}
	})
	t.Run("mcp_json_fails_closed", func(t *testing.T) {
		r := t.TempDir()
		writeFile(t, filepath.Join(r, ".mcp.json"), `{}`)
		if _, err := guidance.Load(guidance.LoadOptions{RepoRoot: r}); !errors.Is(err, security.ErrMCPDenied) {
			t.Fatalf("expected ErrMCPDenied for .mcp.json, got %v", err)
		}
	})
}

func TestGuidanceMalformedSkillSkipsWithWarningAndFailClosesMCP(t *testing.T) {
	// 1. Malformed skill without MCP keywords: AGENTS.md + valid skill A load; warning names broken skill B.
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "AGENTS.md"), "HEALTHY_AGENTS\n")
	writeFile(t, filepath.Join(repo, ".agents", "skills", "skill-a", "SKILL.md"), "---\nname: skill-a\nalways_apply: true\n---\nSKILL_A_OK\n")
	writeFile(t, filepath.Join(repo, ".agents", "skills", "skill-b", "SKILL.md"), "---\nname: skill-b\ndescription: Use when: you deploy\n---\nBROKEN\n")

	b, err := guidance.Load(guidance.LoadOptions{RepoRoot: repo})
	if err != nil {
		t.Fatalf("expected healthy guidance to survive malformed skill B, got %v", err)
	}
	if len(b.Docs) != 1 || !strings.Contains(b.Docs[0].Content, "HEALTHY_AGENTS") {
		t.Fatalf("expected AGENTS.md loaded, got %+v", b.Docs)
	}
	if len(b.ActiveSkills) != 1 || b.ActiveSkills[0].Name != "skill-a" {
		t.Fatalf("expected skill-a loaded, got %+v", b.ActiveSkills)
	}
	if len(b.Warnings) != 1 || !strings.Contains(b.Warnings[0], ".agents/skills/skill-b/SKILL.md") {
		t.Fatalf("expected warning naming skill-b/SKILL.md, got %+v", b.Warnings)
	}
	if b.MCPFailClosed {
		t.Fatal("did not expect MCPFailClosed for non-MCP malformed skill")
	}

	// 2. Malformed skill mentioning mcp_servers MUST fail closed on MCP allowlist narrowing!
	repoMCP := t.TempDir()
	writeFile(t, filepath.Join(repoMCP, "AGENTS.md"), "HEALTHY_AGENTS\n")
	writeFile(t, filepath.Join(repoMCP, ".agents", "skills", "skill-bad-mcp", "SKILL.md"), "---\nname: skill-bad-mcp\ndescription: Use when: deploying\nmcp_servers: [github]\n---\nBROKEN\n")
	bMCP, err := guidance.Load(guidance.LoadOptions{RepoRoot: repoMCP})
	if err != nil {
		t.Fatalf("expected malformed MCP skill to degrade cleanly with fail-closed MCP, got %v", err)
	}
	if !bMCP.MCPFailClosed {
		t.Fatalf("expected MCPFailClosed=true when malformed skill mentions mcp_servers, got %+v", bMCP)
	}
	if len(bMCP.Warnings) != 1 || !strings.Contains(bMCP.Warnings[0], "skill-bad-mcp/SKILL.md") {
		t.Fatalf("expected warning naming skill-bad-mcp/SKILL.md, got %+v", bMCP.Warnings)
	}
	if eff := guidance.FilterBundleMCPServers([]string{"github", "postgres"}, bMCP); len(eff) != 0 {
		t.Fatalf("expected empty fail-closed MCP allowlist, got %+v", eff)
	}
}
