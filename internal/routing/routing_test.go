package routing_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func writeFakeExecutable(t *testing.T, name, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func makeFakePaceScript(t *testing.T, stdoutPayload, stderrNoise string, exitCode int) string {
	t.Helper()
	payloadFile := filepath.Join(t.TempDir(), "pace-out.json")
	if err := os.WriteFile(payloadFile, []byte(stdoutPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' %q >&2\ncat %q\nexit %d\n", stderrNoise, payloadFile, exitCode)
	return writeFakeExecutable(t, "pace", script)
}

func TestPaceReaderLiveFixtureAndAllDegradationCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	nowUnix := int64(1798118907)
	now := time.Unix(nowUnix, 0).UTC()

	// 1. Live JSON with stderr warnings, healthy, exhausted, degraded, stale, and secret-scrubbing.
	payload := fmt.Sprintf(`{
  "schema_version": 2,
  "captured_at_unix_secs": %d,
  "active_count": 3,
  "degraded_count": 1,
  "total_providers": 4,
  "providers": [
    {
      "id": "claude_pro",
      "display_name": "Claude Pro",
      "short_code": "Claude",
      "source_health": "live_local",
      "detected_path": "/home/secret-user/.claude",
      "state": {
        "status": "active",
        "plan_label": "Claude Pro",
        "windows": [
          {
            "kind": "weekly_7d",
            "used": 0.40,
            "elapsed": 0.80,
            "window_secs": 604800,
            "resets_in_secs": 12000,
            "pace": { "kind": "on_pace", "headroom": 0.40 },
            "observed_at_unix_secs": %d
          }
        ],
        "top_attribution": { "top_project": "/private/repo" }
      }
    },
    {
      "id": "chat_gpt_plus",
      "display_name": "ChatGPT Plus",
      "short_code": "Codex",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [
          {
            "kind": "rolling_5h",
            "used": 1.0,
            "elapsed": 0.30,
            "pace": { "kind": "exhausted" },
            "observed_at_unix_secs": %d
          }
        ]
      }
    },
    {
      "id": "google_ultra",
      "display_name": "Google Ultra",
      "short_code": "Gemini",
      "source_health": "parse_error",
      "state": {
        "status": "degraded",
        "reason": "timeout"
      }
    },
    {
      "id": "stale_provider",
      "display_name": "Stale Plan ghp_0123456789abcdef0123456789abcdef0123",
      "short_code": "Stale",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [
          {
            "kind": "weekly_7d",
            "used": 0.10,
            "elapsed": 0.50,
            "pace": { "kind": "on_pace", "headroom": 0.40 },
            "observed_at_unix_secs": %d
          }
        ]
      }
    }
  ]
}`, nowUnix, nowUnix-30, nowUnix-15, nowUnix-600)

	fakePace := makeFakePaceScript(t, payload, "WARN: noisy stderr warning that must never corrupt JSON", 0)
	reader := routing.NewPaceReader(300*time.Second, security.NewSecretBackstop())
	reader.Binary = fakePace
	reader.Now = func() time.Time { return now }

	snap := reader.Read(ctx)
	if !snap.Available || snap.SchemaVersion != 2 {
		t.Fatalf("expected available v2 snapshot, got %+v", snap)
	}
	claude := snap.Providers["claude_pro"]
	if claude.Status != domain.PaceStatusHealthy || claude.Exhausted || claude.MinHeadroom == nil || *claude.MinHeadroom != 0.40 {
		t.Fatalf("unexpected claude_pro reading: %+v", claude)
	}
	codex := snap.Providers["chat_gpt_plus"]
	if codex.Status != domain.PaceStatusExhausted || !codex.Exhausted {
		t.Fatalf("expected chat_gpt_plus exhausted, got %+v", codex)
	}
	gemini := snap.Providers["google_ultra"]
	if gemini.Status != domain.PaceStatusUnknown {
		t.Fatalf("expected degraded/parse_error google_ultra -> unknown, got %+v", gemini)
	}
	stale := snap.Providers["stale_provider"]
	if stale.Status != domain.PaceStatusUnknown || !stale.Stale || stale.Reason != "stale_reading" {
		t.Fatalf("expected stale provider (>300s) -> unknown, got %+v", stale)
	}
	if strings.Contains(stale.DisplayName, "ghp_") {
		t.Fatalf("expected SecretBackstop to scrub display name, got %q", stale.DisplayName)
	}
	rawJSON, _ := json.Marshal(snap)
	if strings.Contains(string(rawJSON), "/home/secret-user") || strings.Contains(string(rawJSON), "/private/repo") {
		t.Fatalf("PaceAllowanceSnapshot must never leak local paths: %s", string(rawJSON))
	}

	// 2. Malformed JSON degrades to unknown / unavailable.
	badJSONBin := makeFakePaceScript(t, "{not-json", "warn", 0)
	rBad := routing.NewPaceReader(300*time.Second, nil)
	rBad.Binary = badJSONBin
	if s := rBad.Read(ctx); s.Available || s.Reason != "pace_malformed_json" {
		t.Fatalf("expected malformed json fallback, got %+v", s)
	}

	// 3. Non-zero exit degrades cleanly.
	failBin := makeFakePaceScript(t, payload, "fatal", 2)
	rFail := routing.NewPaceReader(300*time.Second, nil)
	rFail.Binary = failBin
	if s := rFail.Read(ctx); s.Available || s.Reason != "pace_exec_failed" {
		t.Fatalf("expected exec failure fallback, got %+v", s)
	}

	// 4. Missing binary degrades cleanly.
	rMissing := routing.NewPaceReader(300*time.Second, nil)
	rMissing.Binary = filepath.Join(t.TempDir(), "does-not-exist-pace")
	if s := rMissing.Read(ctx); s.Available || s.Reason != "pace_unavailable" {
		t.Fatalf("expected missing binary fallback, got %+v", s)
	}

	// 5. Real `pace` CLI binary with deterministic `--fixture-dir` & `--now` when installed on host.
	if realPace, err := exec.LookPath("pace"); err == nil {
		fixDir := t.TempDir()
		fixedNow := int64(1798118907)
		rReal := routing.NewPaceReader(300*time.Second, nil)
		rReal.Binary = realPace
		rReal.FixtureDir = fixDir
		rReal.FixedNow = &fixedNow
		liveSnap := rReal.Read(ctx)
		if !liveSnap.Available || liveSnap.SchemaVersion != 2 || liveSnap.CapturedAt == nil || liveSnap.CapturedAt.Unix() != fixedNow {
			t.Fatalf("unexpected real pace --fixture-dir snapshot: %+v", liveSnap)
		}
		for id, pr := range liveSnap.Providers {
			if pr.Status != domain.PaceStatusUnknown {
				t.Fatalf("expected empty fixture provider %s to be unknown, got %+v", id, pr)
			}
		}
	}

	// 6. Regression (Finding 6): negative used/elapsed -> invalid_reading (unknown),
	// unsafe provider IDs are dropped, and secrets past byte 110 are scrubbed BEFORE truncation.
	longPrefix := strings.Repeat("a", 114) + " "
	adversarialPayload := fmt.Sprintf(`{
  "schema_version": 2,
  "captured_at_unix_secs": %d,
  "providers": [
    {
      "id": "/home/user/.claude/secret",
      "display_name": "Evil Path ID",
      "source_health": "live_local",
      "state": {"status": "active", "windows": [{"kind":"weekly_7d","used":0.1,"elapsed":0.5,"observed_at_unix_secs":%d}]}
    },
    {
      "id": "neg_used",
      "display_name": "%sghp_0123456789abcdef0123456789abcdef0123",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [{"kind":"weekly_7d","used":-0.5,"elapsed":0.5,"pace":{"kind":"on_pace","headroom":0.5},"observed_at_unix_secs":%d}]
      }
    }
  ]
}`, nowUnix, nowUnix-10, longPrefix, nowUnix-10)
	rAdv := routing.NewPaceReader(300*time.Second, security.NewSecretBackstop())
	rAdv.Binary = makeFakePaceScript(t, adversarialPayload, "", 0)
	rAdv.Now = func() time.Time { return now }
	advSnap := rAdv.Read(ctx)
	if _, leaked := advSnap.Providers["/home/user/.claude/secret"]; leaked {
		t.Fatal("expected unsafe path provider.id to be dropped from snapshot")
	}
	neg := advSnap.Providers["neg_used"]
	if neg.Status != domain.PaceStatusUnknown || neg.Reason != "invalid_reading" {
		t.Fatalf("expected negative used -> unknown (invalid_reading), got %+v", neg)
	}
	if strings.Contains(neg.DisplayName, "ghp_") || neg.DisplayName != "[redacted]" {
		t.Fatalf("expected secret past truncation boundary scrubbed to [redacted], got %q", neg.DisplayName)
	}
}

func TestOrderedSelectionCrossFamilyManualOverrideAndCraftUncapped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	nowUnix := int64(1798118907)
	now := time.Unix(nowUnix, 0).UTC()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	paceJSON := fmt.Sprintf(`{
  "schema_version": 2,
  "captured_at_unix_secs": %d,
  "providers": [
    {
      "id": "claude_pro",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [{"kind":"weekly_7d","used":1.0,"elapsed":0.5,"pace":{"kind":"exhausted"},"observed_at_unix_secs":%d}]
      }
    },
    {
      "id": "chat_gpt_plus",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [{"kind":"rolling_5h","used":0.95,"elapsed":0.99,"pace":{"kind":"on_pace","headroom":0.04},"observed_at_unix_secs":%d}]
      }
    },
    {
      "id": "google_ultra",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [{"kind":"weekly_7d","used":0.20,"elapsed":0.70,"pace":{"kind":"on_pace","headroom":0.50},"observed_at_unix_secs":%d}]
      }
    }
  ]
}`, nowUnix, nowUnix-10, nowUnix-10, nowUnix-10)

	paceReader := routing.NewPaceReader(300*time.Second, nil)
	paceReader.Binary = makeFakePaceScript(t, paceJSON, "stderr ok", 0)
	paceReader.Now = func() time.Time { return now }

	policy := domain.RoleRoutingPolicy{
		PaceMaxAgeSec: 300,
		ClaimTTLSec:   600,
		Roles: map[string]domain.RoleConfig{
			"reviewer": {
				RequireDifferentFamily: true,
				MinHeadroom:            0.10,
				Choices: []domain.RoleChoice{
					{ID: "rev-vault", Harness: "native", Provider: "openai", ModelFamily: domain.ModelFamilyOpenAI, TrustMode: domain.CraftTrustModeVaultSandbox, BillingSource: "vault_proxy"},
					{ID: "rev-unavail", Harness: "pi", ModelFamily: domain.ModelFamilyLocal, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
					{ID: "rev-claude", Harness: "claude", ModelFamily: domain.ModelFamilyClaude, PaceProviderID: "claude_pro", TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
					{ID: "rev-codex-low", Harness: "codex", ModelFamily: domain.ModelFamilyOpenAI, PaceProviderID: "chat_gpt_plus", TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
					{ID: "rev-gemini-ok", Harness: "acp", Model: "gemini-2.5-pro", ModelFamily: domain.ModelFamilyGemini, PaceProviderID: "google_ultra", TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
				},
			},
			"author": {
				MinHeadroom: 0.10,
				Choices: []domain.RoleChoice{
					{ID: "auth-claude-exh", Harness: "claude", ModelFamily: domain.ModelFamilyClaude, PaceProviderID: "claude_pro", TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
					{ID: "auth-codex-low", Harness: "codex", ModelFamily: domain.ModelFamilyOpenAI, PaceProviderID: "chat_gpt_plus", TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
				},
			},
		},
	}

	avail := func(_ context.Context, ch domain.RoleChoice) bool {
		return ch.ID != "rev-unavail"
	}
	router, err := routing.NewRouter(policy, st, paceReader, avail)
	if err != nil {
		t.Fatal(err)
	}
	router.Now = func() time.Time { return now }

	// 1. Ordered walkthrough records EVERY skipped reason accurately and selects rev-gemini-ok.
	dec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:          "reviewer",
		Mode:          domain.RunModeChore,
		TrustMode:     domain.CraftTrustModeNativeLocal,
		ExcludeFamily: domain.ModelFamilyClaude,
	})
	if err != nil {
		t.Fatalf("Resolve reviewer failed: %v", err)
	}
	if dec.Selected.ID != "rev-gemini-ok" || dec.PaceStatus != domain.PaceStatusHealthy || dec.ClaimID == "" {
		t.Fatalf("unexpected reviewer decision: %+v", dec)
	}
	wantReasons := []string{
		domain.SkipReasonTrustModeMismatch,
		domain.SkipReasonHarnessUnavailable,
		domain.SkipReasonSameModelFamily,
		domain.SkipReasonPaceHeadroomLow,
	}
	if len(dec.Skipped) != len(wantReasons) {
		t.Fatalf("expected %d skipped choices, got %+v", len(wantReasons), dec.Skipped)
	}
	for i, want := range wantReasons {
		if dec.Skipped[i].Reason != want {
			t.Fatalf("skipped[%d] reason = %q, want %q", i, dec.Skipped[i].Reason, want)
		}
	}
	if err := router.ReleaseClaim(ctx, dec.ClaimID); err != nil {
		t.Fatal(err)
	}

	// 2. Manual override wins when valid, but STILL fails closed if same family as ExcludeFamily!
	if _, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:          "reviewer",
		Mode:          domain.RunModeCraft,
		TrustMode:     domain.CraftTrustModeNativeLocal,
		ExcludeFamily: domain.ModelFamilyClaude,
		ManualHarness: "claude",
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected manual override with same family to fail closed with ErrInvalidInput, got %v", err)
	}
	manDec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:          "reviewer",
		Mode:          domain.RunModeCraft,
		TrustMode:     domain.CraftTrustModeNativeLocal,
		ExcludeFamily: domain.ModelFamilyClaude,
		ManualHarness: "codex",
		ManualModel:   "gpt-5-codex",
	})
	if err != nil {
		t.Fatalf("expected valid cross-family manual override to succeed, got %v", err)
	}
	if !manDec.ManualOverride || manDec.Selected.Harness != "codex" || manDec.Selected.ModelFamily != domain.ModelFamilyOpenAI {
		t.Fatalf("unexpected manual override decision: %+v", manDec)
	}

	// 3. Craft Mode is NEVER capped even when ALL available eligible choices are exhausted/low headroom!
	craftDec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:      "author",
		Mode:      domain.RunModeCraft,
		TrustMode: domain.CraftTrustModeNativeLocal,
	})
	if err != nil {
		t.Fatalf("Craft Mode MUST NEVER be blocked by allowance exhaustion: %v", err)
	}
	if craftDec.Selected.ID != "auth-claude-exh" || craftDec.Note != domain.CraftAllowanceBypassNote {
		t.Fatalf("expected Craft bypass on first hard-eligible choice, got %+v", craftDec)
	}
	if len(craftDec.Skipped) != 2 || craftDec.Skipped[0].Reason != domain.SkipReasonPaceExhausted || craftDec.Skipped[1].Reason != domain.SkipReasonPaceHeadroomLow {
		t.Fatalf("expected skipped reasons recorded during Craft bypass, got %+v", craftDec.Skipped)
	}

	// 4. Chore Mode with the exact same exhausted/low-headroom choices MUST block with ErrGateBlocked.
	choreDec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:      "author",
		Mode:      domain.RunModeChore,
		TrustMode: domain.CraftTrustModeNativeLocal,
	})
	if !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected Chore Mode to block with ErrGateBlocked, got err=%v dec=%+v", err, choreDec)
	}

	// 5. Regressions (Findings 1, 3, 5, 11):
	// (a) Official alias (`sonnet`) & unknown model (`mystery-v1`) fail closed under cross-family review.
	for _, req := range []routing.ResolveRequest{
		{Role: "reviewer", Mode: domain.RunModeCraft, TrustMode: domain.CraftTrustModeNativeLocal, ExcludeFamily: domain.ModelFamilyClaude, ManualChoiceID: "rev-claude", ManualModel: "sonnet"},
		{Role: "reviewer", Mode: domain.RunModeCraft, TrustMode: domain.CraftTrustModeNativeLocal, ExcludeFamily: domain.ModelFamilyClaude, ManualHarness: "pi", ManualModel: "mystery-v1"},
		{Role: "reviewer", Mode: domain.RunModeCraft, TrustMode: domain.CraftTrustModeNativeLocal, ExcludeFamily: domain.ModelFamilyUnknown},
		{Role: "reviewer", Mode: domain.RunModeCraft, TrustMode: domain.CraftTrustModeNativeLocal, ExcludeFamily: domain.ModelFamilyUnknown, ManualHarness: "codex"},
	} {
		if _, rerr := router.Resolve(ctx, req); !errors.Is(rerr, security.ErrInvalidInput) {
			t.Fatalf("expected fail-closed ErrInvalidInput for cross-family request %+v, got %v", req, rerr)
		}
	}
	// (b) Manual --model override without --harness picks trust-mode-compatible harness (not Mode A Choices[0]).
	defRouter, err := routing.NewRouter(domain.RoleRoutingPolicy{PaceMaxAgeSec: 120}, nil, paceReader, func(context.Context, domain.RoleChoice) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	// Finding 11: pace_max_age_sec-only policy inherits built-in roles while preserving 120s.
	if defRouter.PolicySnapshot().PaceMaxAgeSec != 120 || len(defRouter.PolicySnapshot().Roles) == 0 {
		t.Fatalf("expected inherited default roles with PaceMaxAgeSec=120, got %+v", defRouter.PolicySnapshot())
	}
	vaultModelDec, err := defRouter.Resolve(ctx, routing.ResolveRequest{
		Role:        "author",
		Mode:        domain.RunModeCraft,
		TrustMode:   domain.CraftTrustModeVaultSandbox,
		ManualModel: "gpt-5",
	})
	if err != nil {
		t.Fatalf("expected vault_sandbox manual model override to succeed: %v", err)
	}
	if vaultModelDec.Selected.Harness != "native" || vaultModelDec.Selected.Provider != "openai" || vaultModelDec.Selected.TrustMode != domain.CraftTrustModeVaultSandbox {
		t.Fatalf("expected vault_sandbox native/openai choice, got %+v", vaultModelDec.Selected)
	}
	// Round 2 Finding 2: model-only override selects matching vendor CLI (claude vs codex) instead of Choices[0].
	revModelDec, err := defRouter.Resolve(ctx, routing.ResolveRequest{
		Role:          "reviewer",
		Mode:          domain.RunModeCraft,
		TrustMode:     domain.CraftTrustModeNativeLocal,
		ExcludeFamily: domain.ModelFamilyOpenAI,
		ManualModel:   "claude-sonnet-4-6",
	})
	if err != nil {
		t.Fatalf("expected reviewer model-only claude override to succeed: %v", err)
	}
	if revModelDec.Selected.Harness != "claude" || revModelDec.Selected.ModelFamily != domain.ModelFamilyClaude || revModelDec.Selected.PaceProviderID != "claude_pro" {
		t.Fatalf("expected reviewer model override to match claude harness, got %+v", revModelDec.Selected)
	}
	authCodexDec, err := defRouter.Resolve(ctx, routing.ResolveRequest{
		Role:        "author",
		Mode:        domain.RunModeCraft,
		TrustMode:   domain.CraftTrustModeNativeLocal,
		ManualModel: "gpt-5-codex",
	})
	if err != nil {
		t.Fatalf("expected author model-only gpt-5-codex override to succeed: %v", err)
	}
	if authCodexDec.Selected.Harness != "codex" || authCodexDec.Selected.ModelFamily != domain.ModelFamilyOpenAI {
		t.Fatalf("expected author gpt-5-codex override to select codex harness, got %+v", authCodexDec.Selected)
	}
	// Round 2 Finding 1: malformed ExcludeFamily fails closed with ErrInvalidInput.
	if _, err := defRouter.Resolve(ctx, routing.ResolveRequest{
		Role:          "author",
		Mode:          domain.RunModeCraft,
		ExcludeFamily: "claude sonnet",
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected malformed ExcludeFamily to fail closed, got %v", err)
	}
	// Round 3 Finding 1: Mode A --provider openai selects codex (not claude), and Mode B --provider openai-compat selects native (not exec).
	modeAProvDec, err := defRouter.Resolve(ctx, routing.ResolveRequest{
		Role:           "author",
		Mode:           domain.RunModeCraft,
		TrustMode:      domain.CraftTrustModeNativeLocal,
		ManualProvider: "openai",
	})
	if err != nil {
		t.Fatalf("expected Mode A --provider openai override to succeed: %v", err)
	}
	if modeAProvDec.Selected.Harness != "codex" || modeAProvDec.Selected.ModelFamily != domain.ModelFamilyOpenAI || modeAProvDec.Selected.Provider != "" {
		t.Fatalf("expected Mode A --provider openai to select codex without ignored provider, got %+v", modeAProvDec.Selected)
	}
	compatRouter, err := routing.NewRouter(domain.DefaultRoleRoutingPolicy(), nil, paceReader, func(_ context.Context, ch domain.RoleChoice) bool {
		if ch.Harness == "exec" {
			return true
		}
		return ch.Harness == "native" && ch.Provider == "openai-compat"
	})
	if err != nil {
		t.Fatal(err)
	}
	compatDec, err := compatRouter.Resolve(ctx, routing.ResolveRequest{
		Role:           "author",
		Mode:           domain.RunModeCraft,
		TrustMode:      domain.CraftTrustModeVaultSandbox,
		ManualProvider: "openai-compat",
		ManualModel:    "my-qwen",
	})
	if err != nil {
		t.Fatalf("expected Mode B --provider openai-compat override to succeed: %v", err)
	}
	if compatDec.Selected.Harness != "native" || compatDec.Selected.Provider != "openai-compat" {
		t.Fatalf("expected Mode B --provider openai-compat to select native harness, got %+v", compatDec.Selected)
	}
	// Round 4 Finding 1: Mode B --provider with local-family models (qwen*, llama*, deepseek*) or --provider ollama
	// MUST still select native (never exec fallback which drops --provider!).
	for _, tc := range []struct {
		provider string
		model    string
	}{
		{"openai-compat", "qwen2.5-coder-32b"},
		{"openai-compat", "llama-3.3-70b"},
		{"ollama", ""},
	} {
		dec, err := compatRouter.Resolve(ctx, routing.ResolveRequest{
			Role:           "author",
			Mode:           domain.RunModeCraft,
			TrustMode:      domain.CraftTrustModeVaultSandbox,
			ManualProvider: tc.provider,
			ManualModel:    tc.model,
		})
		if err != nil {
			t.Fatalf("expected Mode B --provider %s --model %s to succeed: %v", tc.provider, tc.model, err)
		}
		if dec.Selected.Harness != "native" || dec.Selected.Provider != tc.provider {
			t.Fatalf("expected native/%s for model %q, got %+v", tc.provider, tc.model, dec.Selected)
		}
	}
	// Round 3 Finding 2: uppercase YAML harness is canonicalized to lowercase on Selected.Harness.
	upperPol := domain.RoleRoutingPolicy{
		Roles: map[string]domain.RoleConfig{
			"chore": {
				Choices: []domain.RoleChoice{{ID: "c-up", Harness: "EXEC"}},
			},
		},
	}
	upperRouter, err := routing.NewRouter(upperPol, nil, paceReader, func(context.Context, domain.RoleChoice) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	upperDec, err := upperRouter.Resolve(ctx, routing.ResolveRequest{Role: "chore", Mode: domain.RunModeCraft})
	if err != nil || upperDec.Selected.Harness != "exec" {
		t.Fatalf("expected uppercase EXEC canonicalized to lowercase exec, got dec=%+v err=%v", upperDec, err)
	}
	// (c) Choice with empty TrustMode + billing_source=local_auth is skipped in vault_sandbox.
	billingPol := domain.RoleRoutingPolicy{
		Roles: map[string]domain.RoleConfig{
			"chore": {
				Choices: []domain.RoleChoice{
					{ID: "implicit-local", Harness: "exec", BillingSource: "local_auth"},
					{ID: "explicit-vault", Harness: "exec", TrustMode: domain.CraftTrustModeVaultSandbox, BillingSource: "vault_proxy"},
				},
			},
		},
	}
	bRouter, err := routing.NewRouter(billingPol, nil, paceReader, func(context.Context, domain.RoleChoice) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	bDec, err := bRouter.Resolve(ctx, routing.ResolveRequest{Role: "chore", Mode: domain.RunModeCraft, TrustMode: domain.CraftTrustModeVaultSandbox})
	if err != nil || bDec.Selected.ID != "explicit-vault" || len(bDec.Skipped) != 1 || bDec.Skipped[0].Reason != domain.SkipReasonTrustModeMismatch {
		t.Fatalf("expected implicit local_auth skipped with trust_mode_mismatch, got dec=%+v err=%v", bDec, err)
	}
}

func TestConcurrentChoreRoutingDistributesAcrossSlotsWithoutDoubleClaim(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Missing Pace binary -> unknown status; MaxConcurrentClaims caps slots across 3 providers (2 each = 6 slots).
	missingPace := routing.NewPaceReader(300*time.Second, nil)
	missingPace.Binary = filepath.Join(t.TempDir(), "no-pace")

	policy := domain.RoleRoutingPolicy{
		ClaimTTLSec: 600,
		Roles: map[string]domain.RoleConfig{
			"chore": {
				Choices: []domain.RoleChoice{
					{ID: "slot-a", Harness: "exec", Provider: "provider-a", MaxConcurrentClaims: 2},
					{ID: "slot-b", Harness: "exec", Provider: "provider-b", MaxConcurrentClaims: 2},
					{ID: "slot-c", Harness: "exec", Provider: "provider-c", MaxConcurrentClaims: 2},
				},
			},
		},
	}

	router, err := routing.NewRouter(policy, st, missingPace, func(context.Context, domain.RoleChoice) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	router.Now = func() time.Time { return now }

	const totalRequests = 9
	var (
		wg        sync.WaitGroup
		startGate = make(chan struct{})
		mu        sync.Mutex
		selected  = make(map[string]int)
		claims    []string
		blocked   int
		otherErrs []error
	)

	for i := 0; i < totalRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			dec, rerr := router.Resolve(ctx, routing.ResolveRequest{
				Role:  "chore",
				Mode:  domain.RunModeChore,
				RunID: fmt.Sprintf("run-conc-%d", idx),
			})
			mu.Lock()
			defer mu.Unlock()
			if rerr != nil {
				if errors.Is(rerr, security.ErrGateBlocked) {
					blocked++
				} else {
					otherErrs = append(otherErrs, rerr)
				}
				return
			}
			selected[dec.Selected.ID]++
			claims = append(claims, dec.ClaimID)
		}(i)
	}
	close(startGate)
	wg.Wait()

	if len(otherErrs) > 0 {
		t.Fatalf("unexpected concurrent routing errors: %v", otherErrs)
	}
	if len(claims) != 6 || blocked != 3 {
		t.Fatalf("expected exactly 6 claimed and 3 gate-blocked across 3x2 slots, got claimed=%d blocked=%d selected=%v", len(claims), blocked, selected)
	}
	for _, cid := range []string{"slot-a", "slot-b", "slot-c"} {
		if selected[cid] != 2 {
			t.Fatalf("expected exactly 2 claims on %s, got %v", cid, selected)
		}
	}

	// Even with ALL 6 claims full, Craft Mode STILL runs uncapped!
	craftDec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role: "chore",
		Mode: domain.RunModeCraft,
	})
	if err != nil || craftDec.Note != domain.CraftAllowanceBypassNote || craftDec.Selected.ID != "slot-a" {
		t.Fatalf("expected Craft Mode to bypass full concurrent claims, got dec=%+v err=%v", craftDec, err)
	}

	// Releasing one claim frees exactly one slot for Chore Mode.
	if err := router.ReleaseClaim(ctx, claims[0]); err != nil {
		t.Fatal(err)
	}
	nextDec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:  "chore",
		Mode:  domain.RunModeChore,
		RunID: "run-after-release",
	})
	if err != nil || nextDec.ClaimID == "" {
		t.Fatalf("expected freed slot to be acquired after release: dec=%+v err=%v", nextDec, err)
	}
}

func TestCompanionInspectorReadOnlyAvailabilityAndSanitization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	nowUnix := int64(1798118907)
	now := time.Unix(nowUnix, 0).UTC()

	paceBin := makeFakePaceScript(t, fmt.Sprintf(`{"schema_version":2,"captured_at_unix_secs":%d,"providers":[]}`, nowUnix), "", 0)
	baroBin := writeFakeExecutable(t, "baro", "#!/bin/sh\necho 'baro 0.2.0'\n")
	cedeSecretBin := writeFakeExecutable(t, "cede", "#!/bin/sh\necho 'cede ghp_0123456789abcdef0123456789abcdef0123'\n")

	pr := routing.NewPaceReader(300*time.Second, security.NewSecretBackstop())
	pr.Binary = paceBin
	pr.Now = func() time.Time { return now }

	ci := routing.NewCompanionInspector(pr, security.NewSecretBackstop())
	ci.BaroBinary = baroBin
	ci.CedeBinary = cedeSecretBin
	ci.Now = func() time.Time { return now }

	st := ci.Inspect(ctx)
	if st.Pace.Status != "available" || st.PaceAllowance == nil {
		t.Fatalf("expected pace available, got %+v", st.Pace)
	}
	if st.Baro.Status != "available" || st.Baro.Version != "baro 0.2.0" {
		t.Fatalf("expected baro available v0.2.0, got %+v", st.Baro)
	}
	if st.Cede.Status != "available" || strings.Contains(st.Cede.Version, "ghp_") {
		t.Fatalf("expected cede secret scrubbed, got %+v", st.Cede)
	}

	// Missing binaries degrade cleanly to "unavailable".
	missingPR := routing.NewPaceReader(300*time.Second, nil)
	missingPR.Binary = filepath.Join(t.TempDir(), "missing-pace")
	ciMiss := routing.NewCompanionInspector(missingPR, nil)
	ciMiss.BaroBinary = filepath.Join(t.TempDir(), "missing-baro")
	ciMiss.CedeBinary = filepath.Join(t.TempDir(), "missing-cede")

	stMiss := ciMiss.Inspect(ctx)
	if stMiss.Pace.Status != "unavailable" || stMiss.Baro.Status != "unavailable" || stMiss.Cede.Status != "unavailable" || stMiss.PaceAllowance != nil {
		t.Fatalf("expected all missing companions unavailable, got %+v", stMiss)
	}
}

func TestAgyAndOpenCodeAvailabilityAndCrossFamilyRouting(t *testing.T) {
	ctx := context.Background()
	fakeBin := t.TempDir()
	for _, name := range []string{"agy", "opencode"} {
		if err := os.WriteFile(filepath.Join(fakeBin, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Restrict PATH strictly to fakeBin so ONLY agy and opencode (not claude/codex/pi) are installed.
	t.Setenv("PATH", fakeBin)

	avail := routing.NewAvailabilityChecker(nil, nil)
	if !avail(ctx, domain.RoleChoice{Harness: "agy"}) {
		t.Fatal("expected agy to be detected as available on PATH")
	}
	if !avail(ctx, domain.RoleChoice{Harness: "opencode"}) {
		t.Fatal("expected opencode to be detected as available on PATH")
	}
	if avail(ctx, domain.RoleChoice{Harness: "claude"}) {
		t.Fatal("expected missing claude to be unavailable")
	}

	missingPace := routing.NewPaceReader(300*time.Second, nil)
	missingPace.Binary = filepath.Join(t.TempDir(), "no-pace")

	router, err := routing.NewRouter(domain.DefaultRoleRoutingPolicy(), nil, missingPace, avail)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := router.Resolve(ctx, routing.ResolveRequest{
		Role:          "reviewer",
		Mode:          domain.RunModeCraft,
		TrustMode:     domain.CraftTrustModeNativeLocal,
		ExcludeFamily: domain.ModelFamilyClaude,
	})
	if err != nil {
		t.Fatalf("Resolve cross-family reviewer with agy on PATH failed: %v", err)
	}
	if dec.Selected.Harness != "agy" || dec.Selected.ModelFamily != domain.ModelFamilyGemini {
		t.Fatalf("expected cross-family reviewer to route to agy (gemini), got %+v", dec.Selected)
	}
}
