package domain_test

import (
	"math"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestRoleNameAndClaimIDValidation(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"author", "REVIEWER", "planner-1", "chore_v2"} {
		rn, err := domain.NewRoleName(good)
		if err != nil {
			t.Fatalf("expected valid role %q, got err=%v", good, err)
		}
		if rn.String() == "" {
			t.Fatalf("expected non-empty normalized role for %q", good)
		}
	}
	for _, bad := range []string{"", " ", "../escape", "bad role", "bad/role", "role\n"} {
		if _, err := domain.NewRoleName(bad); err == nil {
			t.Fatalf("expected invalid role %q to fail", bad)
		}
	}

	if _, err := domain.NewRoutingClaimID("rclaim-0123456789abcdef"); err != nil {
		t.Fatalf("expected valid claim id, got %v", err)
	}
	if _, err := domain.NewRoutingClaimID("../bad"); err == nil {
		t.Fatal("expected invalid claim id to fail")
	}
}

func TestModelFamilyNormalizationAndInference(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want domain.ModelFamily
	}{
		{"claude", domain.ModelFamilyClaude},
		{"Anthropic", domain.ModelFamilyClaude},
		{"claude-sonnet-4-6", domain.ModelFamilyClaude},
		{"openai", domain.ModelFamilyOpenAI},
		{"gpt-5.3-codex", domain.ModelFamilyOpenAI},
		{"o3-mini", domain.ModelFamilyOpenAI},
		{"codex", domain.ModelFamilyOpenAI},
		{"gemini-2.5-pro", domain.ModelFamilyGemini},
		{"google", domain.ModelFamilyGemini},
		{"grok-4", domain.ModelFamilyGrok},
		{"xai", domain.ModelFamilyGrok},
		{"ollama", domain.ModelFamilyLocal},
		{"llama-3.3", domain.ModelFamilyLocal},
		{"", ""},
	}
	for _, tc := range cases {
		if got := domain.NormalizeModelFamily(tc.raw); got != tc.want {
			t.Fatalf("NormalizeModelFamily(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if got := domain.InferModelFamily("claude", "", ""); got != domain.ModelFamilyClaude {
		t.Fatalf("InferModelFamily(claude) = %q", got)
	}
	if got := domain.InferModelFamily("codex", "", ""); got != domain.ModelFamilyOpenAI {
		t.Fatalf("InferModelFamily(codex) = %q", got)
	}
	if got := domain.InferModelFamily("native", "openai", "openai/gpt-5"); got != domain.ModelFamilyOpenAI {
		t.Fatalf("InferModelFamily(native/openai) = %q", got)
	}
	if got := domain.InferModelFamily("acp", "", "google/gemini-2.5-pro"); got != domain.ModelFamilyGemini {
		t.Fatalf("InferModelFamily(acp/gemini) = %q", got)
	}
	// Regression (Finding 1): official aliases & multi-segment gateway IDs resolve accurately,
	// and unrecognized model IDs fail closed to ModelFamilyUnknown instead of synthetic names.
	for _, tc := range []struct {
		h, p, m string
		want    domain.ModelFamily
	}{
		{"claude", "", "sonnet", domain.ModelFamilyClaude},
		{"claude", "", "opus", domain.ModelFamilyClaude},
		{"claude", "", "haiku", domain.ModelFamilyClaude},
		{"codex", "", "o5-mini", domain.ModelFamilyOpenAI},
		{"acp", "", "openrouter/anthropic/claude-sonnet-4", domain.ModelFamilyClaude},
		{"pi", "", "mystery-v1", domain.ModelFamilyUnknown},
		{"claude", "", "mystery-v1", domain.ModelFamilyClaude},
	} {
		if got := domain.InferModelFamily(tc.h, tc.p, tc.m); got != tc.want {
			t.Fatalf("InferModelFamily(%q,%q,%q) = %q, want %q", tc.h, tc.p, tc.m, got, tc.want)
		}
	}

	// Regression (Round 2 Finding 1): ParseModelFamily and RoleChoice/RoutingDecision reject malformed or control-char families.
	for _, badFam := range []string{"", " ", "claude sonnet", "../evil", "foo\nbar", "bad\tfamily", "a/b"} {
		if _, err := domain.ParseModelFamily(badFam); err == nil {
			t.Fatalf("expected ParseModelFamily(%q) to fail", badFam)
		}
		if badFam != "" && badFam != " " {
			badChoice := domain.RoleChoice{ID: "c1", Harness: "exec", ModelFamily: domain.ModelFamily(badFam)}
			if err := badChoice.Validate(); err == nil {
				t.Fatalf("expected RoleChoice with invalid model_family %q to fail validation", badFam)
			}
		}
	}
	if badWSChoice := (domain.RoleChoice{ID: "c1", Harness: "exec", ModelFamily: "\n"}); badWSChoice.Validate() == nil {
		t.Fatal("expected RoleChoice with whitespace control char model_family to fail validation")
	}
	// Regression (Round 3 Finding 1 & 2): single-vendor CLIs keep fixed family; ModelFamily.Valid & RoleChoice.Validate reject control chars.
	if got := domain.InferModelFamily("claude", "openai", ""); got != domain.ModelFamilyClaude {
		t.Fatalf("expected claude CLI to stay ModelFamilyClaude despite ignored provider=openai, got %q", got)
	}
	if got := domain.InferModelFamily("codex", "anthropic", ""); got != domain.ModelFamilyOpenAI {
		t.Fatalf("expected codex CLI to stay ModelFamilyOpenAI despite ignored provider=anthropic, got %q", got)
	}
	if got := domain.InferModelFamily("agy", "", ""); got != domain.ModelFamilyGemini {
		t.Fatalf("expected agy CLI to default to ModelFamilyGemini, got %q", got)
	}
	if got := domain.InferModelFamily("agy", "openai", ""); got != domain.ModelFamilyGemini {
		t.Fatalf("expected agy CLI to stay ModelFamilyGemini despite ignored provider=openai, got %q", got)
	}
	if got := domain.InferModelFamily("opencode", "anthropic", "claude-sonnet-4-6"); got != domain.ModelFamilyClaude {
		t.Fatalf("expected opencode with claude-sonnet-4-6 -> ModelFamilyClaude, got %q", got)
	}
	if got := domain.InferModelFamily("opencode", "", "openai/gpt-5"); got != domain.ModelFamilyOpenAI {
		t.Fatalf("expected opencode with openai/gpt-5 -> ModelFamilyOpenAI, got %q", got)
	}
	if domain.ModelFamily("claude\r\n").Valid() || domain.ModelFamily(" claude ").Valid() {
		t.Fatal("expected ModelFamily.Valid() to reject control chars and surrounding whitespace")
	}
	if badHarness := (domain.RoleChoice{ID: "c1", Harness: "exec\n"}); badHarness.Validate() == nil {
		t.Fatal("expected RoleChoice with newline in harness to fail validation")
	}
	badExclDec := domain.RoutingDecision{
		Role:           "reviewer",
		Mode:           domain.RunModeCraft,
		Selected:       domain.RoleChoice{ID: "r1", Harness: "codex", ModelFamily: domain.ModelFamilyOpenAI},
		ExcludedFamily: "claude\r\n",
		PaceStatus:     domain.PaceStatusHealthy,
		DecidedAt:      time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	}
	if err := badExclDec.Validate(); err == nil {
		t.Fatal("expected RoutingDecision with control chars in ExcludedFamily to fail validation")
	}
	badSkippedDec := domain.RoutingDecision{
		Role:       "reviewer",
		Mode:       domain.RunModeCraft,
		Selected:   domain.RoleChoice{ID: "r1", Harness: "codex", ModelFamily: domain.ModelFamilyOpenAI},
		Skipped:    []domain.SkippedChoice{{ChoiceID: "s1", Harness: "claude", ModelFamily: "../bad", Reason: domain.SkipReasonSameModelFamily}},
		PaceStatus: domain.PaceStatusHealthy,
		DecidedAt:  time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
	}
	if err := badSkippedDec.Validate(); err == nil {
		t.Fatal("expected RoutingDecision with malformed skipped model_family to fail validation")
	}
}

func TestRoleChoiceAndPolicyValidationInvariants(t *testing.T) {
	t.Parallel()
	def := domain.DefaultRoleRoutingPolicy()
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultRoleRoutingPolicy failed validation: %v", err)
	}
	if def.IsEmpty() {
		t.Fatal("default policy should not be empty")
	}
	sawAgy, sawOpenCode := false, false
	for _, rc := range def.Roles {
		for _, ch := range rc.Choices {
			if ch.Harness == "agy" {
				sawAgy = true
			}
			if ch.Harness == "opencode" {
				sawOpenCode = true
			}
		}
	}
	if !sawAgy || !sawOpenCode {
		t.Fatalf("expected DefaultRoleRoutingPolicy to include first-class agy and opencode choices (agy=%v opencode=%v)", sawAgy, sawOpenCode)
	}
	// Regression (Round 1 A#11): default reviewer choices must never hardcode synthetic ModelFamilyLocal
	// on unbound multi-vendor opencode (which would weaken fail-closed cross-family review).
	for _, ch := range def.Roles["reviewer"].Choices {
		if ch.Harness == "opencode" && ch.Model == "" && ch.ModelFamily == domain.ModelFamilyLocal {
			t.Fatalf("unbound opencode reviewer choice must not hardcode ModelFamilyLocal: %+v", ch)
		}
	}
	cloned := def.Clone()
	cloned.Roles["author"].Choices[0].Model = "mutated"
	if def.Roles["author"].Choices[0].Model == "mutated" {
		t.Fatal("Clone must not share slice backing array")
	}

	// Mode A cannot use vault_proxy billing.
	badModeA := domain.RoleChoice{
		ID:            "bad-mode-a",
		Harness:       "claude",
		TrustMode:     domain.CraftTrustModeNativeLocal,
		BillingSource: "vault_proxy",
	}
	if err := badModeA.Validate(); err == nil {
		t.Fatal("expected native_local with vault_proxy billing to fail validation")
	}

	// Mode B cannot use consumer local_auth / subscription / arbitrary unapproved billing sources.
	for _, billing := range []string{"local_auth", "subscription", "consumer_oauth"} {
		badModeB := domain.RoleChoice{
			ID:            "bad-mode-b",
			Harness:       "native",
			TrustMode:     domain.CraftTrustModeVaultSandbox,
			BillingSource: billing,
		}
		if err := badModeB.Validate(); err == nil {
			t.Fatalf("expected vault_sandbox with %q billing to fail validation", billing)
		}
	}
	// Regression (Finding 5): CompatibleWithTrustMode checks BillingSource even when TrustMode is empty.
	implicitLocal := domain.RoleChoice{ID: "imp-a", Harness: "exec", BillingSource: "local_auth"}
	if implicitLocal.CompatibleWithTrustMode(domain.CraftTrustModeVaultSandbox) {
		t.Fatal("expected billing_source=local_auth to be incompatible with vault_sandbox")
	}
	implicitVault := domain.RoleChoice{ID: "imp-b", Harness: "exec", BillingSource: "vault_proxy"}
	if implicitVault.CompatibleWithTrustMode(domain.CraftTrustModeNativeLocal) {
		t.Fatal("expected billing_source=vault_proxy to be incompatible with native_local")
	}

	// Duplicate choice IDs, invalid MinHeadroom, and negative claims must fail closed.
	dupRole := domain.RoleConfig{
		Choices: []domain.RoleChoice{
			{ID: "dup", Harness: "exec"},
			{ID: "dup", Harness: "exec"},
		},
	}
	if err := dupRole.Validate(); err == nil {
		t.Fatal("expected duplicate choice IDs to fail")
	}
	for _, badHeadroom := range []float64{-0.1, 1.5, math.NaN(), math.Inf(1)} {
		rc := domain.RoleConfig{
			Choices:     []domain.RoleChoice{{ID: "c1", Harness: "exec"}},
			MinHeadroom: badHeadroom,
		}
		if err := rc.Validate(); err == nil {
			t.Fatalf("expected invalid min_headroom %v to fail", badHeadroom)
		}
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	dec := domain.RoutingDecision{
		Role:       "reviewer",
		Mode:       domain.RunModeCraft,
		Selected:   domain.RoleChoice{ID: "r1", Harness: "codex", ModelFamily: domain.ModelFamilyOpenAI},
		PaceStatus: domain.PaceStatusHealthy,
		DecidedAt:  now,
	}
	if err := dec.Validate(); err != nil {
		t.Fatalf("valid RoutingDecision failed: %v", err)
	}

	claim := domain.RoutingClaim{
		ClaimID:     "rclaim-abc123",
		ProviderKey: "pace:claude_pro",
		RunID:       "run-1",
		Role:        "chore",
		CreatedAt:   now,
		ExpiresAt:   now.Add(10 * time.Minute),
	}
	if err := claim.Validate(); err != nil {
		t.Fatalf("valid RoutingClaim failed: %v", err)
	}
	claim.ExpiresAt = now
	if err := claim.Validate(); err == nil {
		t.Fatal("expected RoutingClaim with expires_at <= created_at to fail")
	}
}
