package sandbox_test

import (
	"crypto/rand"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func synthSecret(t *testing.T, prefix string, n int) string {
	t.Helper()
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	max := big.NewInt(int64(len(chars)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			t.Fatal(err)
		}
		b[i] = chars[idx.Int64()]
	}
	return prefix + string(b)
}

func TestLoadRepoConfig(t *testing.T) {
	t.Run("missing returns ok false", func(t *testing.T) {
		dir := t.TempDir()
		cfg, ok, err := sandbox.LoadRepoConfig(dir, nil)
		if err != nil || ok || cfg.Image != "" {
			t.Fatalf("expected absent .oap.yaml to return (zero, false, nil), got cfg=%+v ok=%v err=%v", cfg, ok, err)
		}
	})

	t.Run("valid yaml loads cleanly", func(t *testing.T) {
		dir := t.TempDir()
		body := `image: alpine:latest
setup:
  - echo setup
verify: ./scripts/test
harness: acp
allowed_paths:
  - internal/**
denied_paths:
  - .github/**
pacing_budget:
  max_pending_per_human: 3
  max_outbound_per_channel_hour: 5
publish_window:
  timezone: America/Los_Angeles
  days:
    - mon
    - tue
  start: "09:00"
  end: "17:00"
`
		if err := os.WriteFile(filepath.Join(dir, ".oap.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, ok, err := sandbox.LoadRepoConfig(dir, nil)
		if err != nil || !ok {
			t.Fatalf("LoadRepoConfig failed: ok=%v err=%v", ok, err)
		}
		if cfg.Image != "alpine:latest" || cfg.Harness != "acp" || cfg.Verify != "./scripts/test" || len(cfg.Setup) != 1 {
			t.Fatalf("unexpected decoded config: %+v", cfg)
		}
		if cfg.PacingBudget == nil || cfg.PacingBudget.MaxPendingPerHuman != 3 || cfg.PublishWindow == nil || cfg.PublishWindow.Timezone != "America/Los_Angeles" {
			t.Fatalf("unexpected decoded governance fields: %+v", cfg)
		}
	})

	t.Run("rejects unknown fields escaping symlink and secrets", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".oap.yaml"), []byte("unknown_field: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sandbox.LoadRepoConfig(dir, nil); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for unknown field, got %v", err)
		}

		tok := synthSecret(t, "gh"+"p_", 36)
		if err := os.WriteFile(filepath.Join(dir, ".oap.yaml"), []byte("verify: \"echo "+tok+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sandbox.LoadRepoConfig(dir, nil); !errors.Is(err, security.ErrSecretDetected) {
			t.Fatalf("expected ErrSecretDetected for secret in .oap.yaml, got %v", err)
		}

		parent := t.TempDir()
		repo := filepath.Join(parent, "repo")
		if err := os.MkdirAll(repo, 0o750); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(parent, "outside.yaml")
		if err := os.WriteFile(outside, []byte("image: alpine:latest\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../outside.yaml", filepath.Join(repo, ".oap.yaml")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sandbox.LoadRepoConfig(repo, nil); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for escaping .oap.yaml symlink, got %v", err)
		}
	})
}
