package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestUsageExplainTokensCacheSavingsAndUnknownPace(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        "run-usage-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      "org/demo",
		Harness:   "native",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRunUsage(context.Background(), "run-usage-1", domain.UsageSummary{
		Requests:     4,
		InputTokens:  100_000,
		OutputTokens: 10_000,
		LastModel:    "claude-sonnet-4-6",
		Providers:    []string{"anthropic"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendEvent(context.Background(), domain.Event{
		ID:        "ev-usage-1",
		RunID:     "run-usage-1",
		Seq:       1,
		Type:      "meter",
		Timestamp: now,
		Summary:   "turn usage",
		Metadata:  map[string]string{"cached_input_tokens": "80000"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "usage", "--explain",
		"--session", "run-usage-1",
		"--state-dir", stateDir,
		"--pace-bin", "nonexistent-pace-bin",
	}, &out, &errOut); code != 0 {
		t.Fatalf("usage --explain failed (code=%d): %s", code, errOut.String())
	}

	var rep usageExplainReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode usage report: %v (%s)", err, out.String())
	}
	if rep.TotalRuns != 1 || rep.InputTokens != 100_000 || rep.CachedInputTokens != 80_000 || rep.CacheHitRatio != 0.8 {
		t.Fatalf("unexpected token/cache aggregation: %+v", rep)
	}
	if rep.EstimatedCacheSavingUSD <= 0 {
		t.Fatalf("expected positive prompt-cache savings, got %+v", rep)
	}
	if rep.PaceStatus != "unknown" {
		t.Fatalf("expected unknown pace status when binary unavailable, got %q", rep.PaceStatus)
	}
	if len(rep.Explanation) < 3 {
		t.Fatalf("expected detailed explanation lines, got %+v", rep.Explanation)
	}

	// Human-readable output also renders cleanly.
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"usage", "--explain",
		"--state-dir", stateDir,
		"--pace-bin", "nonexistent-pace-bin",
	}, &out, &errOut); code != 0 {
		t.Fatalf("human usage --explain failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "80.0%") || !strings.Contains(out.String(), "pace=unknown") {
		t.Fatalf("unexpected human usage output:\n%s", out.String())
	}

	// Craft session usage + custom --config pricing + read-only state dir + invalid --session rejection.
	st2, err := store.OpenSQLite(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.CreateCraftSession(context.Background(), domain.CraftSession{
		ID:            "craft-usage-1",
		RepoRoot:      t.TempDir(),
		BaseCommit:    "abc123",
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       "native",
		BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status:        domain.CraftStatusActive,
		Model:         "custom-fast",
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.AppendCraftEntry(context.Background(), domain.CraftEntry{
		ID:          "ent-usage-1",
		SessionID:   "craft-usage-1",
		Seq:         1,
		Kind:        domain.CraftEntryAssistant,
		PayloadJSON: `{"input_tokens":50000,"output_tokens":5000}`,
		CreatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	cfgYAML := "pricing:\n  models:\n    custom-fast:\n      input_per_1m: 10.0\n      output_per_1m: 20.0\n      cached_input_per_1m: 1.0\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(stateDir, 0o700) }()

	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "usage", "--explain",
		"--session", "craft-usage-1",
		"--state-dir", stateDir,
		"--config", cfgPath,
		"--pace-bin", "nonexistent-pace-bin",
	}, &out, &errOut); code != 0 {
		t.Fatalf("read-only craft usage --explain failed (code=%d): %s", code, errOut.String())
	}
	var craftRep usageExplainReport
	if err := json.Unmarshal(out.Bytes(), &craftRep); err != nil {
		t.Fatalf("decode craft usage report: %v", err)
	}
	// 50,000 * $10/1M = $0.50 input + 5,000 * $20/1M = $0.10 output => $0.60
	if craftRep.TotalRuns != 1 || craftRep.InputTokens != 50_000 || craftRep.EstimatedUSD < 0.59 || craftRep.EstimatedUSD > 0.61 {
		t.Fatalf("expected custom pricing $0.60 for craft session in read-only state dir, got %+v", craftRep)
	}

	// Malformed --session ID MUST return non-zero error!
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"usage", "--explain", "--session", "../bad", "--state-dir", stateDir, "--pace-bin", "nonexistent-pace-bin",
	}, &out, &errOut); code == 0 {
		t.Fatal("expected non-zero exit code for malformed --session ID")
	}
}
