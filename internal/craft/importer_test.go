package craft_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestImportForeignSessionsAllFourFormatsAndMemorySearch(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	repoDir := t.TempDir()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	leakedSecret := "ghp_" + "ForeignImportSecretToken1234567890"

	cases := []struct {
		format      string
		fileName    string
		content     string
		wantKeyword string
		wantFile    string
		wantMinEnt  int
	}{
		{
			format:   "claude",
			fileName: "claude-session.jsonl",
			content: strings.Join([]string{
				`{"type":"user","sessionId":"cl-001","cwd":"` + repoDir + `","timestamp":"2026-12-20T10:00:00Z","message":{"role":"user","content":"Fix oauth pkce verifier timeout"}}`,
				`{"type":"assistant","sessionId":"cl-001","timestamp":"2026-12-20T10:01:00Z","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"Inspecting pkce verifier with leaked token ` + leakedSecret + `"},{"type":"tool_use","id":"tu-1","name":"Edit","input":{"file_path":"` + filepath.Join(repoDir, "internal/auth/pkce.go") + `"}}]}}`,
				`{"type":"user","sessionId":"cl-001","timestamp":"2026-12-20T10:02:00Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-1","content":"Applied edit cleanly."}]}}`,
			}, "\n") + "\n",
			wantKeyword: "pkce",
			wantFile:    "internal/auth/pkce.go",
			wantMinEnt:  4,
		},
		{
			format:   "codex",
			fileName: "codex-rollout.jsonl",
			content: strings.Join([]string{
				`{"type":"session_meta","timestamp":"2026-12-21T08:00:00Z","payload":{"id":"cx-002","cwd":"` + repoDir + `","model":"gpt-5.4-codex"}}`,
				`{"type":"event_msg","timestamp":"2026-12-21T08:00:05Z","payload":{"type":"user_message","message":"Optimize merkle tree hashing"}}`,
				`{"type":"response_item","timestamp":"2026-12-21T08:00:10Z","payload":{"type":"function_call","call_id":"fc-1","name":"write","arguments":"{\"path\":\"internal/store/merkle.go\"}"}}`,
				`{"type":"response_item","timestamp":"2026-12-21T08:00:12Z","payload":{"type":"function_call_output","call_id":"fc-1","output":"ok"}}`,
				`{"type":"response_item","timestamp":"2026-12-21T08:00:15Z","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Merkle hashing optimized cleanly."}]}}`,
			}, "\n") + "\n",
			wantKeyword: "merkle",
			wantFile:    "internal/store/merkle.go",
			wantMinEnt:  4,
		},
		{
			format:   "pi",
			fileName: "pi-session.jsonl",
			content: strings.Join([]string{
				`{"type":"session","id":"pi-003","cwd":"` + repoDir + `","timestamp":"2026-12-22T09:00:00Z"}`,
				`{"type":"message","id":"n1","parentId":"","timestamp":"2026-12-22T09:00:01Z","message":{"role":"user","content":"Audit websocket backpressure queue"}}`,
				`{"type":"message","id":"n2","parentId":"n1","timestamp":"2026-12-22T09:00:05Z","message":{"role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"Checking queue bounds"},{"type":"toolCall","id":"tc-1","name":"edit","arguments":{"path":"internal/control/ws_queue.go"}}]}}`,
				`{"type":"message","id":"n3","parentId":"n2","timestamp":"2026-12-22T09:00:08Z","message":{"role":"toolResult","toolCallId":"tc-1","toolName":"edit","content":[{"type":"text","text":"Updated ws_queue.go"}]}}`,
			}, "\n") + "\n",
			wantKeyword: "backpressure",
			wantFile:    "internal/control/ws_queue.go",
			wantMinEnt:  4,
		},
		{
			format:   "agy",
			fileName: "agy-transcript.json",
			content: `{
  "conversation_id": "agy-004",
  "workspace": "` + repoDir + `",
  "model": "gemini-3-pro",
  "messages": [
    {"role": "user", "content": "Harden sandbox seccomp profile", "timestamp": "2026-12-23T11:00:00Z"},
    {"role": "assistant", "content": "Updating seccomp allowlist.", "tool_calls": [{"id": "ag-1", "name": "edit_file", "arguments": {"path": "internal/sandbox/seccomp.go"}}], "timestamp": "2026-12-23T11:01:00Z"},
    {"role": "tool_result", "tool_call_id": "ag-1", "tool_name": "edit_file", "content": "Patched seccomp.go cleanly.", "timestamp": "2026-12-23T11:02:00Z"}
  ]
}`,
			wantKeyword: "seccomp",
			wantFile:    "internal/sandbox/seccomp.go",
			wantMinEnt:  4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			srcDir := t.TempDir()
			srcPath := filepath.Join(srcDir, tc.fileName)
			if err := os.WriteFile(srcPath, []byte(tc.content), 0o400); err != nil {
				t.Fatal(err)
			}
			// Lock directory read-only (0o500) to prove importer never writes or mutates source dir.
			if err := os.Chmod(srcDir, 0o500); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Chmod(srcDir, 0o700) }()

			beforeStat, err := os.Stat(srcPath)
			if err != nil {
				t.Fatal(err)
			}

			out, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
				Format:     tc.format,
				SourcePath: srcPath,
				RepoDir:    repoDir,
				Now:        func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("ImportForeignSession(%s) failed: %v", tc.format, err)
			}
			if out.EntriesImported < tc.wantMinEnt {
				t.Fatalf("expected >= %d entries imported, got %d", tc.wantMinEnt, out.EntriesImported)
			}
			if out.Session.BillingSource != "imported:"+tc.format {
				t.Fatalf("unexpected billing_source: %q", out.Session.BillingSource)
			}
			if tc.format == "claude" && out.RedactedCount == 0 {
				t.Fatal("expected leaked secret in claude fixture to be redacted")
			}

			afterStat, err := os.Stat(srcPath)
			if err != nil || !afterStat.ModTime().Equal(beforeStat.ModTime()) || afterStat.Size() != beforeStat.Size() {
				t.Fatalf("source file was modified during read-only import")
			}

			// Verify zero leaked secrets persisted anywhere in craft_entries.
			entries, err := st.ListCraftEntries(ctx, out.Session.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.Contains(e.PayloadJSON, leakedSecret) {
					t.Fatalf("secret leaked into persisted craft_entry: %s", e.PayloadJSON)
				}
			}

			// Verify immediate FTS5 + file-blame discoverability via SearchSessionMemory!
			hits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
				RepoRoot: repoDir,
				Keyword:  tc.wantKeyword,
				FilePath: tc.wantFile,
			})
			if err != nil {
				t.Fatalf("SearchSessionMemory(%s) failed: %v", tc.format, err)
			}
			if len(hits) != 1 || hits[0].SessionID != out.Session.ID || hits[0].MatchReason != "keyword+file_blame" {
				t.Fatalf("expected imported %s session in memory search, got %+v", tc.format, hits)
			}
		})
	}
}

func TestImportForeignSessionHostileSecurityBoundaries(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	t.Run("canary_leak_fails_closed_with_zero_persisted_sessions", func(t *testing.T) {
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "canary.jsonl")
		if err := os.WriteFile(p, []byte(`{"type":"user","content":"leak `+canary.Token()+`"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = craft.ImportForeignSession(ctx, st, craft.ImportRequest{
			Format:     "claude",
			SourcePath: p,
			Canary:     canary,
		})
		if !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("expected ErrCanaryLeak, got %v", err)
		}
		sessions, lerr := st.ListCraftSessions(ctx, 10)
		if lerr != nil || len(sessions) != 0 {
			t.Fatalf("expected zero persisted sessions after canary abort, got %d err=%v", len(sessions), lerr)
		}
	})

	t.Run("symlink_rejected", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.jsonl")
		linkFile := filepath.Join(dir, "link.jsonl")
		if err := os.WriteFile(realFile, []byte(`{"type":"user","content":"hi"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, linkFile); err != nil {
			t.Fatal(err)
		}
		_, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
			Format:     "claude",
			SourcePath: linkFile,
		})
		if !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlink import, got %v", err)
		}
	})

	t.Run("path_traversal_rejected", func(t *testing.T) {
		_, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
			Format:     "claude",
			SourcePath: "../outside.jsonl",
		})
		if !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("expected ErrPathDenied for traversal import path, got %v", err)
		}
	})

	t.Run("oversized_file_rejected", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "huge.jsonl")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(craft.MaxImportFileBytes + 1024); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		_, err = craft.ImportForeignSession(ctx, st, craft.ImportRequest{
			Format:     "claude",
			SourcePath: p,
		})
		if !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for oversized >32 MiB file, got %v", err)
		}
	})

	t.Run("json_escaped_canary_in_pi_source_id_fails_closed", func(t *testing.T) {
		canary, err := security.GenerateCanary()
		if err != nil {
			t.Fatal(err)
		}
		// Escape leading 'o' as \u006f so raw byte scan does not match, proving decoded scrub catches it!
		escaped := `\u006f` + canary.Token()[1:]
		p := filepath.Join(t.TempDir(), "pi-esc.jsonl")
		raw := `{"type":"message","id":"` + escaped + `","parentId":"","message":{"role":"user","content":"hello"}}` + "\n"
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = craft.ImportForeignSession(ctx, st, craft.ImportRequest{
			Format:     "pi",
			SourcePath: p,
			Canary:     canary,
		})
		if !errors.Is(err, security.ErrCanaryLeak) {
			t.Fatalf("expected ErrCanaryLeak for JSON-escaped canary in Pi id, got %v", err)
		}
	})

	t.Run("inner_content_blocks_bounded_to_entry_cap", func(t *testing.T) {
		var blocks []string
		for i := 0; i < 6000; i++ {
			blocks = append(blocks, `{"type":"tool_use","id":"t","name":"read","input":{"path":"a.go"}}`)
		}
		p := filepath.Join(t.TempDir(), "claude-many-blocks.jsonl")
		raw := `{"type":"assistant","message":{"role":"assistant","content":[` + strings.Join(blocks, ",") + `]}}` + "\n"
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
			Format:     "claude",
			SourcePath: p,
			RepoDir:    t.TempDir(),
		})
		if err != nil {
			t.Fatalf("expected capped import to succeed cleanly, got %v", err)
		}
		if out.EntriesImported != 5000 {
			t.Fatalf("expected entries capped strictly at 5000, got %d", out.EntriesImported)
		}
	})
}

func TestImportForeignSessionRedactsNewlineEscapedToolArgsAndCanary(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	repoDir := t.TempDir()
	ghTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

	// 1. Claude Write tool_use with secret token immediately after newline inside input.content.
	claudeLine, _ := json.Marshal(map[string]any{
		"type":      "assistant",
		"sessionId": "claude-c1",
		"cwd":       repoDir,
		"message": map[string]any{
			"role": "assistant",
			"content": []any{
				map[string]any{
					"type": "tool_use",
					"id":   "tu-1",
					"name": "Write",
					"input": map[string]any{
						"file_path": "cfg.txt",
						"content":   "header line\n" + ghTok + "\nfooter c1needle",
					},
				},
			},
		},
	})
	claudePath := filepath.Join(t.TempDir(), "claude-secret.jsonl")
	if err := os.WriteFile(claudePath, append(claudeLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	cOut, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "claude",
		SourcePath: claudePath,
		RepoDir:    repoDir,
	})
	if err != nil {
		t.Fatalf("claude import failed: %v", err)
	}
	if cOut.RedactedCount == 0 {
		t.Fatalf("expected RedactedCount > 0 for newline-prefixed secret in Claude Write args, got 0")
	}

	// 2. Codex function_call with string-encoded arguments containing "\nghp_...".
	codexArgs, _ := json.Marshal(map[string]any{
		"file_path": "env.txt",
		"content":   "line1\n" + ghTok + "\ncodexneedle",
	})
	codexLine, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type":      "function_call",
			"call_id":   "call-1",
			"name":      "write_file",
			"arguments": string(codexArgs),
		},
	})
	codexPath := filepath.Join(t.TempDir(), "codex-secret.jsonl")
	if err := os.WriteFile(codexPath, append(codexLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	xOut, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "codex",
		SourcePath: codexPath,
		RepoDir:    repoDir,
	})
	if err != nil {
		t.Fatalf("codex import failed: %v", err)
	}
	if xOut.RedactedCount == 0 {
		t.Fatalf("expected RedactedCount > 0 for newline-prefixed secret in Codex string-encoded args, got 0")
	}

	// Verify raw token is absent from craft_entries, SearchSessionMemory snippets, AND raw SQLite/WAL bytes (covering session_memory_fts).
	for _, sessID := range []string{cOut.Session.ID, xOut.Session.ID} {
		entries, eerr := st.ListCraftEntries(ctx, sessID)
		if eerr != nil {
			t.Fatal(eerr)
		}
		for _, ent := range entries {
			if strings.Contains(ent.PayloadJSON, ghTok) || strings.Contains(ent.PayloadJSON, "ghp_") {
				t.Fatalf("expected 0 occurrences of raw token in craft_entries (%s), got %q", sessID, ent.PayloadJSON)
			}
		}
	}
	for _, name := range []string{"oap.db", "oap.db-wal"} {
		data, rerr := os.ReadFile(filepath.Join(stateDir, name))
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			t.Fatal(rerr)
		}
		if bytes.Contains(data, []byte(ghTok)) {
			t.Fatalf("expected raw token absent from %s (covering craft_entries and session_memory_fts)", name)
		}
	}
	for _, kw := range []string{"c1needle", "codexneedle"} {
		hits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
			RepoRoot: repoDir,
			Keyword:  kw,
		})
		if err != nil {
			t.Fatalf("SearchSessionMemory(%s) failed: %v", kw, err)
		}
		if len(hits) != 1 {
			t.Fatalf("expected 1 hit for %s, got %+v", kw, hits)
		}
		if strings.Contains(hits[0].Snippet, ghTok) || strings.Contains(hits[0].Snippet, "ghp_") {
			t.Fatalf("unredacted secret returned in SearchSessionMemory(%s) snippet: %q", kw, hits[0].Snippet)
		}
	}

	// 3. Codex string-encoded arguments containing JSON-escaped canary ("\u006fap_canary_...") aborts fail-closed!
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	escCanary := `\u006f` + canary.Token()[1:]
	codexCanaryLine := `{"type":"response_item","payload":{"type":"function_call","call_id":"call-c","name":"write","arguments":"{\"content\":\"` + escCanary + `\"}"}}` + "\n"
	codexCanaryPath := filepath.Join(t.TempDir(), "codex-canary.jsonl")
	if err := os.WriteFile(codexCanaryPath, []byte(codexCanaryLine), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeSess, err := st.ListCraftSessions(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "codex",
		SourcePath: codexCanaryPath,
		RepoDir:    repoDir,
		Canary:     canary,
	}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for JSON-escaped canary in Codex string-encoded arguments, got %v", err)
	}
	afterSess, err := st.ListCraftSessions(ctx, 50)
	if err != nil || len(afterSess) != len(beforeSess) {
		t.Fatalf("expected zero new sessions on canary abort: before=%d after=%d err=%v", len(beforeSess), len(afterSess), err)
	}
}

func TestImportForeignSessionFromSubdirNormalizesToGitRoot(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@local",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@local",
		)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, cerr, string(out))
		}
	}
	runGit("init", "-b", "main")
	subDir := filepath.Join(repoDir, "sub")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "a.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init")

	lines := strings.Join([]string{
		`{"type":"user","sessionId":"sub-1","cwd":` + mustJSONQuote(subDir) + `,"message":{"role":"user","content":"Fix subdir bug subdirneedle"}}`,
		`{"type":"assistant","sessionId":"sub-1","cwd":` + mustJSONQuote(subDir) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Edit","input":{"file_path":"a.go"}}]}}`,
	}, "\n") + "\n"
	srcPath := filepath.Join(t.TempDir(), "subdir.jsonl")
	if err := os.WriteFile(srcPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "claude",
		SourcePath: srcPath,
	})
	if err != nil {
		t.Fatalf("ImportForeignSession from subdir failed: %v", err)
	}
	wantRepo := filepath.Clean(repoDir)
	if out.Session.RepoRoot != wantRepo {
		t.Fatalf("expected session.RepoRoot == %q, got %q", wantRepo, out.Session.RepoRoot)
	}
	if len(out.TouchedFiles) != 1 || out.TouchedFiles[0] != "sub/a.go" {
		t.Fatalf("expected TouchedFiles [sub/a.go], got %+v", out.TouchedFiles)
	}

	hits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: wantRepo,
		Keyword:  "subdirneedle",
		FilePath: "sub/a.go",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].SessionID != out.Session.ID {
		t.Fatalf("expected SearchSessionMemory from repo root to find subdir-imported session, got %+v", hits)
	}
}

func TestImportForeignSessionEscapedNonJSONAndDeepNesting(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	tok1 := "gh" + "p_JsonlEscapedSecretToken1234567890"
	tok2 := "gh" + "p_LineReadEscapedSecret1234567890"
	tok3 := "gh" + "p_CurlEscapedSecretToken12345678901"
	tok4 := "gh" + "p_FencedEscapedSecretToken123456789"
	tok5 := "gh" + "p_HttpUnicodeEscapedSecret12345678"
	tok6 := "gh" + "p_DeepNestPlainSecretToken123456789"
	tok7 := "gh" + "p_DeepNestNewlineSecret123456789012"
	tok8 := "gh" + "p_DeepNestLiteralBackN123456789012"

	// Build a 20-level-deep nested JSON object containing secrets at depth 20, including
	// a literal backslash-n ("log x\nghp_...") string leaf that must never be double-escaped.
	deepPlain := map[string]any{"secret": tok6, "note": "deepneedle"}
	deepEscaped := map[string]any{"secret": "prefix\n" + tok7}
	deepLiteral := map[string]any{"secret": `log x\n` + tok8}
	for i := 0; i < 20; i++ {
		deepPlain = map[string]any{"lvl": deepPlain}
		deepEscaped = map[string]any{"lvl": deepEscaped}
		deepLiteral = map[string]any{"lvl": deepLiteral}
	}
	deepPlainJSON, err := json.Marshal(deepPlain)
	if err != nil {
		t.Fatal(err)
	}
	deepEscapedJSON, err := json.Marshal(deepEscaped)
	if err != nil {
		t.Fatal(err)
	}
	deepLiteralJSON, err := json.Marshal(deepLiteral)
	if err != nil {
		t.Fatal(err)
	}

	repoDir := t.TempDir()
	lines := strings.Join([]string{
		`{"type":"user","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"user","content":` + mustJSONQuote(`{"a":1}`+"\n"+`{"k":"\n`+tok1+`"}`) + `}}`,
		`{"type":"user","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"user","content":` + mustJSONQuote(`42: {"token":"\r`+tok2+`"}`) + `}}`,
		`{"type":"assistant","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"command":` + mustJSONQuote(`curl -d '{"k":"\n`+tok3+`"}'`) + `}}]}}`,
		`{"type":"assistant","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"assistant","content":` + mustJSONQuote("```json\n{\"k\":\"\\t"+tok4+"\"}\n```") + `}}`,
		`{"type":"user","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"user","content":` + mustJSONQuote("HTTP 200 OK\n{\"k\":\"\\u000a"+tok5+"\"}") + `}}`,
		`{"type":"assistant","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"d1","name":"Write","input":` + string(deepPlainJSON) + `}]}}`,
		`{"type":"assistant","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"d2","name":"Write","input":` + string(deepEscapedJSON) + `}]}}`,
		`{"type":"assistant","sessionId":"esc-1","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"d3","name":"Write","input":` + string(deepLiteralJSON) + `}]}}`,
	}, "\n") + "\n"
	srcPath := filepath.Join(t.TempDir(), "escaped.jsonl")
	if err := os.WriteFile(srcPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "claude",
		SourcePath: srcPath,
		RepoDir:    repoDir,
	})
	if err != nil {
		t.Fatalf("ImportForeignSession failed: %v", err)
	}
	entries, err := st.ListCraftEntries(ctx, out.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	allTokens := []string{tok1, tok2, tok3, tok4, tok5, tok6, tok7, tok8}
	var joined strings.Builder
	for _, e := range entries {
		joined.WriteString(e.PayloadJSON)
		joined.WriteByte('\n')
	}
	gotAll := joined.String()
	for _, tok := range allTokens {
		if strings.Contains(gotAll, tok) {
			t.Fatalf("raw secret %q survived in craft_entries", tok)
		}
	}
	if !strings.Contains(gotAll, `\n[REDACTED]`) && !strings.Contains(gotAll, `\\n[REDACTED]`) {
		t.Fatalf("expected newline escape preserved next to [REDACTED], got:\n%s", gotAll)
	}

	// Verify unicode-escaped canary in non-pure-JSON text fails closed with zero rows persisted.
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	escCanary := `\u006f` + strings.TrimPrefix(canary.Token(), "o")
	canaryLine := `{"type":"user","sessionId":"esc-canary","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"user","content":` + mustJSONQuote("HTTP 200 OK\n{\"x\":\""+escCanary+"\"}") + `}}` + "\n"
	canaryPath := filepath.Join(t.TempDir(), "canary_escaped.jsonl")
	if err := os.WriteFile(canaryPath, []byte(canaryLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "claude",
		SourcePath: canaryPath,
		RepoDir:    repoDir,
		Canary:     canary,
	}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for unicode-escaped canary in non-JSON text, got %v", err)
	}

	// Verify unicode-escaped canary at depth 20 fails closed with ErrCanaryLeak.
	deepCanary := map[string]any{"secret": "log x\\n" + escCanary}
	for i := 0; i < 20; i++ {
		deepCanary = map[string]any{"lvl": deepCanary}
	}
	deepCanaryJSON, _ := json.Marshal(deepCanary)
	deepCanaryLine := `{"type":"assistant","sessionId":"deep-canary","cwd":` + mustJSONQuote(repoDir) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"dc1","name":"Write","input":` + string(deepCanaryJSON) + `}]}}` + "\n"
	deepCanaryPath := filepath.Join(t.TempDir(), "deep_canary.jsonl")
	if err := os.WriteFile(deepCanaryPath, []byte(deepCanaryLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
		Format:     "claude",
		SourcePath: deepCanaryPath,
		RepoDir:    repoDir,
		Canary:     canary,
	}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for depth-20 unicode-escaped canary, got %v", err)
	}
}

func TestImportForeignSessionFromSymlinkedCheckout(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	realRepo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = realRepo
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@local",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@local",
		)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, cerr, string(out))
		}
	}
	runGit("init", "-b", "main")
	subDir := filepath.Join(realRepo, "sub")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "a.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init")

	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realRepo, linkDir); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		cwd      string
		filePath string
		wantFile string
	}{
		{"abs_under_link_root", linkDir, filepath.Join(linkDir, "sub", "a.go"), "sub/a.go"},
		{"rel_from_link_subdir", filepath.Join(linkDir, "sub"), "a.go", "sub/a.go"},
		{"nonexistent_leaf_under_link_subdir", filepath.Join(linkDir, "sub"), filepath.Join(linkDir, "sub", "new.go"), "sub/new.go"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := strings.Join([]string{
				`{"type":"user","sessionId":"sym-1","cwd":` + mustJSONQuote(tc.cwd) + `,"message":{"role":"user","content":"Symlink import test"}}`,
				`{"type":"assistant","sessionId":"sym-1","cwd":` + mustJSONQuote(tc.cwd) + `,"message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Edit","input":{"file_path":` + mustJSONQuote(tc.filePath) + `}}]}}`,
			}, "\n") + "\n"
			srcPath := filepath.Join(t.TempDir(), tc.name+".jsonl")
			if err := os.WriteFile(srcPath, []byte(lines), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := craft.ImportForeignSession(ctx, st, craft.ImportRequest{
				Format:     "claude",
				SourcePath: srcPath,
			})
			if err != nil {
				t.Fatalf("ImportForeignSession failed: %v", err)
			}
			if len(out.TouchedFiles) != 1 || out.TouchedFiles[0] != tc.wantFile {
				t.Fatalf("expected TouchedFiles [%s], got %+v", tc.wantFile, out.TouchedFiles)
			}
		})
	}
}

func mustJSONQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
