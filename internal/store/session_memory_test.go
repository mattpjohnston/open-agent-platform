package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestSessionMemoryFTS5AndFileBlameCrossSessionLookup(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	repoA := "/repos/alpha"
	repoB := "/repos/beta"

	for _, s := range []domain.CraftSession{
		{
			ID: "craft-a1", RepoRoot: repoA, BaseCommit: "1111111", Mode: domain.CraftTrustModeNativeLocal,
			Harness: "native", Model: "claude-opus-4-6", BillingSource: "local_auth",
			Status: domain.CraftStatusCompleted, CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
		},
		{
			ID: "craft-a2", RepoRoot: repoA, BaseCommit: "2222222", Mode: domain.CraftTrustModeNativeLocal,
			Harness: "codex", Model: "gpt-5.4", BillingSource: "local_auth",
			Status: domain.CraftStatusCompleted, CreatedAt: now.Add(-1 * time.Hour), UpdatedAt: now.Add(-1 * time.Hour),
		},
		{
			ID: "craft-b1", RepoRoot: repoB, BaseCommit: "3333333", Mode: domain.CraftTrustModeNativeLocal,
			Harness: "native", Model: "gemini-2.5-pro", BillingSource: "local_auth",
			Status: domain.CraftStatusCompleted, CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := st.CreateCraftSession(ctx, s); err != nil {
			t.Fatalf("CreateCraftSession(%s): %v", s.ID, err)
		}
	}

	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-a1-1", SessionID: "craft-a1", Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"Fixed WAL checkpoint starvation in internal/store/sqlite.go by raising busy_timeout."}`,
		CreatedAt:   now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionTouchedFiles(ctx, "craft-a1", repoA, "aaa1111", []string{"internal/store/sqlite.go", "internal/store/craft.go"}, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-a2-1", SessionID: "craft-a2", Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"Refactored OIDC JWKS verification timeout handling."}`,
		CreatedAt:   now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionTouchedFiles(ctx, "craft-a2", repoA, "bbb2222", []string{"internal/auth/oidc.go"}, now.Add(-1*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Same keyword in repoB MUST NOT leak into repoA queries by default.
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-b1-1", SessionID: "craft-b1", Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"Fixed WAL checkpoint starvation in another repository."}`,
		CreatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionTouchedFiles(ctx, "craft-b1", repoB, "ccc3333", []string{"internal/store/sqlite.go"}, now); err != nil {
		t.Fatal(err)
	}

	// 1. Keyword FTS5 search scoped strictly to repoA.
	kwHits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repoA,
		Keyword:  "starvation busy_timeout",
	})
	if err != nil {
		t.Fatalf("SearchSessionMemory keyword failed: %v", err)
	}
	if len(kwHits) != 1 || kwHits[0].SessionID != "craft-a1" || kwHits[0].MatchReason != "keyword" {
		t.Fatalf("expected only craft-a1 keyword hit in repoA, got %+v", kwHits)
	}
	if !strings.Contains(kwHits[0].Snippet, "starvation") {
		t.Fatalf("expected FTS snippet to contain matched term, got %q", kwHits[0].Snippet)
	}

	// 2. File-blame lookup scoped to repoA (exact and directory prefix).
	fileHits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repoA,
		FilePath: "internal/store/sqlite.go",
	})
	if err != nil {
		t.Fatalf("SearchSessionMemory file_blame failed: %v", err)
	}
	if len(fileHits) != 1 || fileHits[0].SessionID != "craft-a1" || fileHits[0].MatchReason != "file_blame" {
		t.Fatalf("expected craft-a1 file_blame hit, got %+v", fileHits)
	}

	// 3. Combined keyword + file-blame query returns intersection only.
	bothHits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repoA,
		Keyword:  "starvation",
		FilePath: "internal/store",
	})
	if err != nil {
		t.Fatalf("SearchSessionMemory combined failed: %v", err)
	}
	if len(bothHits) != 1 || bothHits[0].SessionID != "craft-a1" || bothHits[0].MatchReason != "keyword+file_blame" {
		t.Fatalf("expected craft-a1 combined hit, got %+v", bothHits)
	}

	// 4. Hostile FTS5 syntax characters do not error or inject SQL.
	if _, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repoA,
		Keyword:  `foo" OR (bar:baz) NEAR/5 * ; DROP TABLE craft_sessions; --`,
	}); err != nil {
		t.Fatalf("hostile FTS5 syntax should be safely sanitized, got err=%v", err)
	}

	// 5. Path traversal rejected fail-closed on file blame & touched file recording.
	if err := st.RecordSessionTouchedFiles(ctx, "craft-a1", repoA, "", []string{"../etc/passwd"}, now); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for traversal in RecordSessionTouchedFiles, got %v", err)
	}
	if _, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{RepoRoot: repoA, FilePath: "../secret"}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for traversal in SearchSessionMemory, got %v", err)
	}
}

func TestSessionMemoryV10ToV11BackfillScrubsSecrets(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-legacy", RepoRoot: "/repos/legacy", BaseCommit: "abcdef1", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: "local_auth", Status: domain.CraftStatusCompleted, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-leg-1", SessionID: "craft-legacy", Kind: domain.CraftEntryUser,
		PayloadJSON: `{"text":"Investigate memory migration backfill"}`, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Downgrade to v10 and inject a raw secret row directly into craft_entries to prove
	// the v10->v11 migration scrubs secrets BEFORE indexing into session_memory_fts.
	dbPath := filepath.Join(dir, "oap.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	leakedSecret := "ghp_" + "SecretBackfillTestToken1234567890"
	if _, err := rawDB.ExecContext(ctx, `DROP TABLE IF EXISTS session_memory_fts; DROP TABLE IF EXISTS session_touched_files; PRAGMA user_version = 10;`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO craft_entries (id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at) VALUES ('ent-leg-2', 'craft-legacy', 'ent-leg-1', 2, 'assistant', ?, '', ?)`,
		`{"text":"token was `+leakedSecret+` during migration"}`, now.UnixNano(),
	); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	// Re-open triggers v10 -> v11 migration + backfill.
	upgraded, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatalf("v10->v11 migration failed: %v", err)
	}
	defer func() { _ = upgraded.Close() }()

	// Verify raw secret never landed in session_memory_fts.
	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = checkDB.Close() }()
	var leakedCount int
	if err := checkDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_memory_fts WHERE content LIKE ?`, "%"+leakedSecret+"%").Scan(&leakedCount); err != nil {
		t.Fatal(err)
	}
	if leakedCount != 0 {
		t.Fatalf("expected 0 unredacted secrets in session_memory_fts after backfill, got %d", leakedCount)
	}

	hits, err := upgraded.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: "/repos/legacy",
		Keyword:  "backfill",
	})
	if err != nil {
		t.Fatalf("SearchSessionMemory after v10->v11 backfill failed: %v", err)
	}
	if len(hits) != 1 || hits[0].SessionID != "craft-legacy" {
		t.Fatalf("expected backfilled hit for craft-legacy, got %+v", hits)
	}
}

func TestSessionMemoryRedactsStraddling32KiBNoStarvationAndAtomicCreate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	repo := "/repos/scale"

	// 1. Long session with 60 matching entries must NOT starve a second matching session!
	for _, id := range []string{"craft-noisy", "craft-other"} {
		if err := st.CreateCraftSession(ctx, domain.CraftSession{
			ID: id, RepoRoot: repo, BaseCommit: "1111111", Mode: domain.CraftTrustModeNativeLocal,
			Harness: "native", BillingSource: "local_auth", Status: domain.CraftStatusCompleted,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 60; i++ {
		if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
			ID: fmt.Sprintf("ent-noisy-%03d", i), SessionID: "craft-noisy", Kind: domain.CraftEntryAssistant,
			PayloadJSON: `{"text":"quorum election retry timeout in consensus loop"}`, CreatedAt: now.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: "ent-other-1", SessionID: "craft-other", Kind: domain.CraftEntryAssistant,
		PayloadJSON: `{"text":"quorum election resolved cleanly"}`, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionTouchedFiles(ctx, "craft-other", repo, "aaa", []string{"internal/consensus/raft.go"}, now); err != nil {
		t.Fatal(err)
	}

	hits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{RepoRoot: repo, Keyword: "quorum", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected both sessions returned without starvation, got %d: %+v", len(hits), hits)
	}

	// Combined keyword + file_path must still find craft-other even though craft-noisy has 60 matching entries!
	combHits, err := st.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repo, Keyword: "quorum", FilePath: "internal/consensus/raft.go", Limit: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(combHits) != 1 || combHits[0].SessionID != "craft-other" {
		t.Fatalf("expected craft-other on combined keyword+file_blame without starvation, got %+v", combHits)
	}

	// 2. Atomic CreateCraftSessionWithEntriesAtomic rolls back completely on invalid entry.
	_, _, err = st.CreateCraftSessionWithEntriesAtomic(ctx,
		domain.CraftSession{
			ID: "craft-atomic-fail", RepoRoot: repo, BaseCommit: "2222222", Mode: domain.CraftTrustModeNativeLocal,
			Harness: "native", BillingSource: "local_auth", Status: domain.CraftStatusActive,
			CreatedAt: now, UpdatedAt: now,
		},
		[]domain.CraftEntry{{
			ID: "ent-bad-parent", SessionID: "craft-atomic-fail", ParentID: "ent-missing",
			Kind: domain.CraftEntryUser, PayloadJSON: `{"text":"hi"}`, CreatedAt: now,
		}},
		[]string{"go-craft"},
		[]string{"main.go"},
		"2222222",
	)
	if err == nil {
		t.Fatal("expected CreateCraftSessionWithEntriesAtomic to fail on missing parent")
	}
	if _, found, gerr := st.GetCraftSession(ctx, "craft-atomic-fail"); gerr != nil || found {
		t.Fatalf("expected atomic rollback leaving zero orphaned session, found=%v err=%v", found, gerr)
	}

	// 3. Straddling 32 KiB secret during v10->v11 backfill must be redacted BEFORE truncation.
	_ = st.Close()
	dbPath := filepath.Join(dir, "oap.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	straddleSecret := "ghp_" + "StraddleBoundarySecretToken987654321"
	payload := fmt.Sprintf(`{"text":"%s%s"}`, strings.Repeat("x", 32758), straddleSecret)
	if _, err := rawDB.ExecContext(ctx, `DROP TABLE IF EXISTS session_memory_fts; DROP TABLE IF EXISTS session_touched_files; PRAGMA user_version = 10;`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO craft_entries (id, session_id, parent_id, seq, kind, payload_json, context_edit_target_id, created_at) VALUES ('ent-straddle', 'craft-other', 'ent-other-1', 2, 'assistant', ?, '', ?)`,
		payload, now.UnixNano(),
	); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	st2, err := store.OpenSQLite(dir, security.NewSecretBackstop())
	if err != nil {
		t.Fatalf("re-open v10->v11 with straddling secret failed: %v", err)
	}
	defer func() { _ = st2.Close() }()

	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = checkDB.Close() }()
	var leaked int
	if err := checkDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_memory_fts WHERE content LIKE '%ghp_Straddle%'`).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("expected 0 partial secret prefixes in session_memory_fts across 32KiB boundary, got %d", leaked)
	}

	// 4. Case-sensitive directory prefix matching: Docs/spec.md must NOT match FilePath: "docs"
	// (neither pure file_blame nor combined keyword+file_blame).
	for _, sdef := range []struct {
		id, path string
	}{
		{"craft-case-upper", "Docs/spec.md"},
		{"craft-case-lower", "docs/guide.md"},
	} {
		if err := st2.CreateCraftSession(ctx, domain.CraftSession{
			ID: sdef.id, RepoRoot: repo, BaseCommit: "3333333", Mode: domain.CraftTrustModeNativeLocal,
			Harness: "native", BillingSource: "local_auth", Status: domain.CraftStatusActive,
			CreatedAt: now, UpdatedAt: now.Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st2.AppendCraftEntry(ctx, domain.CraftEntry{
			ID: "ent-" + sdef.id, SessionID: sdef.id, Kind: domain.CraftEntryUser,
			PayloadJSON: `{"text":"caseprefixmarker documentation update"}`, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st2.RecordSessionTouchedFiles(ctx, sdef.id, repo, "3333333", []string{sdef.path}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	caseBlameHits, err := st2.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repo, FilePath: "docs", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(caseBlameHits) != 1 || caseBlameHits[0].SessionID != "craft-case-lower" || len(caseBlameHits[0].MatchedFiles) != 1 || caseBlameHits[0].MatchedFiles[0] != "docs/guide.md" {
		t.Fatalf("expected ONLY craft-case-lower with docs/guide.md for FilePath=docs, got %+v", caseBlameHits)
	}
	caseCombHits, err := st2.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot: repo, Keyword: "caseprefixmarker", FilePath: "docs", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(caseCombHits) != 1 || caseCombHits[0].SessionID != "craft-case-lower" || len(caseCombHits[0].MatchedFiles) != 1 {
		t.Fatalf("expected ONLY craft-case-lower on combined keyword+FilePath=docs, got %+v", caseCombHits)
	}
}
