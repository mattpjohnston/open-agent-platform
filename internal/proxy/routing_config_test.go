package proxy_test

import (
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func TestParseConfigRoutingSectionAndStrictValidation(t *testing.T) {
	t.Parallel()

	routingOnlyYAML := []byte(`
routing:
  pace_max_age_sec: 180
  claim_ttl_sec: 900
  roles:
    author:
      choices:
        - id: author-claude
          harness: claude
          model: claude-sonnet-4-6
          model_family: claude
          pace_provider_id: claude_pro
          trust_mode: native_local
          billing_source: local_auth
    reviewer:
      require_different_family: true
      choices:
        - id: reviewer-codex
          harness: codex
          model_family: openai
          pace_provider_id: chat_gpt_plus
          trust_mode: native_local
          billing_source: local_auth
    chore:
      min_headroom: 0.15
      choices:
        - id: chore-exec
          harness: exec
          model_family: local
          trust_mode: vault_sandbox
          billing_source: vault_proxy
          max_concurrent_claims: 2
`)

	cfg, err := proxy.ParseConfig(routingOnlyYAML)
	if err != nil {
		t.Fatalf("ParseConfig routing-only yaml failed: %v", err)
	}
	if cfg.Routing == nil || cfg.Routing.PaceMaxAgeSec != 180 || cfg.Routing.ClaimTTLSec != 900 {
		t.Fatalf("unexpected parsed routing config: %+v", cfg.Routing)
	}
	if !cfg.Routing.Roles["reviewer"].RequireDifferentFamily {
		t.Fatal("expected reviewer.require_different_family = true")
	}
	if cfg.Routing.Roles["chore"].Choices[0].MaxConcurrentClaims != 2 {
		t.Fatalf("expected max_concurrent_claims=2, got %+v", cfg.Routing.Roles["chore"].Choices[0])
	}
	if cfg.Routing.Roles["chore"].Choices[0].TrustMode != domain.CraftTrustModeVaultSandbox {
		t.Fatalf("expected vault_sandbox trust mode, got %q", cfg.Routing.Roles["chore"].Choices[0].TrustMode)
	}

	// Routing-only config still activates default env-based provider registry cleanly.
	reg, err := proxy.BuildRegistryForConfig(cfg, func(string) string { return "" })
	if err != nil || reg == nil {
		t.Fatalf("BuildRegistryForConfig on routing-only config failed: reg=%v err=%v", reg, err)
	}

	// Unknown credential or account-rotation fields must fail closed under KnownFields(true).
	badUnknownField := []byte(`
routing:
  roles:
    author:
      choices:
        - id: c1
          harness: claude
          oauth_token: "forbidden"
`)
	if _, err := proxy.ParseConfig(badUnknownField); err == nil {
		t.Fatal("expected unknown oauth_token field in routing config to fail closed")
	}

	badRotationField := []byte(`
routing:
  roles:
    author:
      choices:
        - id: c1
          harness: claude
          account_rotation: true
`)
	if _, err := proxy.ParseConfig(badRotationField); err == nil {
		t.Fatal("expected unknown account_rotation field in routing config to fail closed")
	}

	// Mode B vault_sandbox choice with local_auth billing must fail closed.
	badTrustMismatch := []byte(`
routing:
  roles:
    chore:
      choices:
        - id: c1
          harness: native
          trust_mode: vault_sandbox
          billing_source: local_auth
`)
	if _, err := proxy.ParseConfig(badTrustMismatch); err == nil {
		t.Fatal("expected vault_sandbox with local_auth billing to fail closed")
	}
}
