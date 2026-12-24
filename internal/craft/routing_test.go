package craft_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type stubRoutingHarness struct {
	name      string
	available bool
	onOpen    func(cfg harness.CraftOpenConfig)
	onTurn    func(workDir string, input harness.TurnInput) (harness.TurnResult, error)
}

func (h *stubRoutingHarness) Name() string { return h.name }
func (h *stubRoutingHarness) Detect(_ context.Context) (harness.HarnessInfo, error) {
	return harness.HarnessInfo{Name: h.name, Available: h.available}, nil
}
func (h *stubRoutingHarness) Open(_ context.Context, cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
	if h.onOpen != nil {
		h.onOpen(cfg)
	}
	return &stubRoutingHandle{
		workDir: cfg.WorkDir,
		onTurn:  h.onTurn,
		events:  make(chan domain.Event),
	}, nil
}

type stubRoutingHandle struct {
	workDir string
	onTurn  func(workDir string, input harness.TurnInput) (harness.TurnResult, error)
	events  chan domain.Event
	closed  bool
}

func (s *stubRoutingHandle) NativeSessionID() string { return "" }
func (s *stubRoutingHandle) RunTurn(_ context.Context, input harness.TurnInput) (harness.TurnResult, error) {
	return s.onTurn(s.workDir, input)
}
func (s *stubRoutingHandle) Steer(_ context.Context, _ string) error { return nil }
func (s *stubRoutingHandle) Queue(_ context.Context, _ string) error { return nil }
func (s *stubRoutingHandle) Interrupt(_ context.Context) error       { return nil }
func (s *stubRoutingHandle) Events() <-chan domain.Event             { return s.events }
func (s *stubRoutingHandle) Close(_ context.Context) error {
	if !s.closed {
		s.closed = true
		close(s.events)
	}
	return nil
}

func TestCraftEngineRoleRoutingAndCrossFamilyReview(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := initTestGitRepo(t, map[string]string{
		"hello.txt":         "v0\n",
		"scripts/test-fast": "#!/bin/sh\ngrep -qx 'v1' hello.txt\n",
	})
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	reg := harness.NewCraftRegistry()
	if err := reg.Register(&stubRoutingHarness{
		name:      "claude",
		available: true,
		onTurn: func(workDir string, _ harness.TurnInput) (harness.TurnResult, error) {
			if err := os.WriteFile(filepath.Join(workDir, "hello.txt"), []byte("v1\n"), 0o600); err != nil {
				return harness.TurnResult{}, err
			}
			return harness.TurnResult{AssistantText: "updated hello.txt to v1"}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	var reviewerCalled bool
	if err := reg.Register(&stubRoutingHarness{
		name:      "codex",
		available: true,
		onTurn: func(_ string, _ harness.TurnInput) (harness.TurnResult, error) {
			reviewerCalled = true
			return harness.TurnResult{AssistantText: "VERDICT: CLEAN"}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	policy := domain.RoleRoutingPolicy{
		ClaimTTLSec: 600,
		Roles: map[string]domain.RoleConfig{
			"author": {
				Choices: []domain.RoleChoice{
					{ID: "auth-claude", Harness: "claude", Model: "claude-sonnet-4-6", ModelFamily: domain.ModelFamilyClaude, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
				},
			},
			"reviewer": {
				RequireDifferentFamily: true,
				Choices: []domain.RoleChoice{
					// Same family as author -> must be skipped!
					{ID: "rev-claude-same", Harness: "claude", Model: "claude-sonnet-4-6", ModelFamily: domain.ModelFamilyClaude, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
					// Distinct family -> must be selected!
					{ID: "rev-codex-diff", Harness: "codex", Model: "gpt-5-codex", ModelFamily: domain.ModelFamilyOpenAI, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
				},
			},
		},
	}

	missingPace := routing.NewPaceReader(300*time.Second, nil)
	missingPace.Binary = filepath.Join(t.TempDir(), "no-pace")
	router, err := routing.NewRouter(policy, st, missingPace, func(cctx context.Context, ch domain.RoleChoice) bool {
		h, ok := reg.Get(ch.Harness)
		if !ok {
			return false
		}
		info, derr := h.Detect(cctx)
		return derr == nil && info.Available
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := &craft.Engine{
		Store:     st,
		Harnesses: reg,
		Router:    router,
		StateDir:  stateDir,
	}

	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:    repo,
		Goal:       "update hello.txt to v1",
		Mode:       domain.CraftTrustModeNativeLocal,
		Role:       "author",
		ReviewRole: "reviewer",
	})
	if err != nil {
		t.Fatalf("craft Start with role routing failed: %v", err)
	}
	if !reviewerCalled {
		t.Fatal("expected cross-family codex reviewer to be invoked")
	}
	if out.Session.Harness != "claude" || out.Session.RoutingDecision == nil || out.Session.RoutingDecision.Selected.ID != "auth-claude" {
		t.Fatalf("unexpected author session routing: %+v", out.Session)
	}
	if out.Review == nil || !out.Review.Clean || out.Review.Harness != "codex" || out.Review.RoutingDecision == nil {
		t.Fatalf("unexpected cross-family review summary: %+v", out.Review)
	}
	if len(out.Review.RoutingDecision.Skipped) != 1 || out.Review.RoutingDecision.Skipped[0].Reason != domain.SkipReasonSameModelFamily {
		t.Fatalf("expected same-family reviewer skipped with same_model_family, got %+v", out.Review.RoutingDecision.Skipped)
	}

	// Verify persisted RoutingDecision in SQLite and verify all routing claims were released on completion!
	persisted, found, err := st.GetCraftSession(ctx, out.Session.ID)
	if err != nil || !found || persisted.RoutingDecision == nil || persisted.RoutingDecision.Selected.ID != "auth-claude" {
		t.Fatalf("persisted craft session routing decision mismatch: found=%v err=%v dec=%+v", found, err, persisted.RoutingDecision)
	}
	claims, err := st.ListActiveRoutingClaims(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 0 {
		t.Fatalf("expected all craft routing claims released after completion, still active: %+v", claims)
	}

	// Manual same-family review override MUST fail closed!
	if _, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:       repo,
		Goal:          "update hello.txt to v1",
		Mode:          domain.CraftTrustModeNativeLocal,
		Role:          "author",
		ReviewRole:    "reviewer",
		ReviewHarness: "claude",
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected same-family --review-harness override to fail closed, got %v", err)
	}

	// Regression (Finding 2): Routed reviewer preserves revDec.Selected.Provider instead of inheriting author's provider!
	var openProviders []string
	if err := reg.Register(&stubRoutingHarness{
		name:      "native",
		available: true,
		onOpen: func(cfg harness.CraftOpenConfig) {
			openProviders = append(openProviders, cfg.Provider)
		},
		onTurn: func(workDir string, input harness.TurnInput) (harness.TurnResult, error) {
			if input.Role == "review" {
				return harness.TurnResult{AssistantText: "VERDICT: CLEAN"}, nil
			}
			if err := os.WriteFile(filepath.Join(workDir, "hello.txt"), []byte("v1\n"), 0o600); err != nil {
				return harness.TurnResult{}, err
			}
			return harness.TurnResult{AssistantText: "done"}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&stubRoutingHarness{
		name:      "acp",
		available: true,
		onTurn: func(_ string, _ harness.TurnInput) (harness.TurnResult, error) {
			return harness.TurnResult{AssistantText: "ok"}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	provPolicy := domain.RoleRoutingPolicy{
		Roles: map[string]domain.RoleConfig{
			"author": {
				Choices: []domain.RoleChoice{
					{ID: "auth-native-anth", Harness: "native", Provider: "anthropic", ModelFamily: domain.ModelFamilyClaude, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
				},
			},
			"reviewer": {
				RequireDifferentFamily: true,
				Choices: []domain.RoleChoice{
					{ID: "rev-native-anth", Harness: "native", Provider: "anthropic", ModelFamily: domain.ModelFamilyClaude, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
					{ID: "rev-native-oai", Harness: "native", Provider: "openai", ModelFamily: domain.ModelFamilyOpenAI, TrustMode: domain.CraftTrustModeNativeLocal, BillingSource: "local_auth"},
				},
			},
		},
	}
	provRouter, err := routing.NewRouter(provPolicy, st, missingPace, func(context.Context, domain.RoleChoice) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	eng.Router = provRouter
	if _, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:    repo,
		Goal:       "update hello.txt",
		Mode:       domain.CraftTrustModeNativeLocal,
		Role:       "author",
		ReviewRole: "reviewer",
	}); err != nil {
		t.Fatalf("native routed author+reviewer failed: %v", err)
	}
	if len(openProviders) != 2 || openProviders[0] != "anthropic" || openProviders[1] != "openai" {
		t.Fatalf("expected author provider=anthropic and reviewer provider=openai, got %v", openProviders)
	}

	// Regression (Finding 3): Author with unknown model family + require_different_family reviewer MUST fail closed!
	if _, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:     repo,
		Goal:        "update hello.txt",
		Mode:        domain.CraftTrustModeNativeLocal,
		HarnessName: "acp",
		ReviewRole:  "reviewer",
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected unknown author family with cross-family ReviewRole to fail closed, got %v", err)
	}
}
