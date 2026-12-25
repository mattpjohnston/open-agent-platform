package craft_test

import (
	"context"
	"errors"
	"os"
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
