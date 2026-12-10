package domain

import (
	"math"
	"testing"
	"time"
)

func TestPluginProtocolConstant(t *testing.T) {
	if PluginProtocol != "oap.plugin.v1" {
		t.Fatalf("unexpected PluginProtocol: %q", PluginProtocol)
	}
}

func TestRunValidate(t *testing.T) {
	now := time.Now().UTC()
	valid := Run{
		ID:        "run-1",
		Mode:      RunModeCraft,
		Status:    RunStatusRunning,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid run rejected: %v", err)
	}

	invalidMode := valid
	invalidMode.Mode = "unknown"
	if err := invalidMode.Validate(); err == nil {
		t.Fatal("expected error for invalid run mode")
	}

	invalidStatus := valid
	invalidStatus.Status = "unknown"
	if err := invalidStatus.Validate(); err == nil {
		t.Fatal("expected error for invalid run status")
	}

	emptyID := valid
	emptyID.ID = "  "
	if err := emptyID.Validate(); err == nil {
		t.Fatal("expected error for blank run id")
	}
}

func TestPolicyCraftModeRejectsLimits(t *testing.T) {
	tests := []struct {
		name    string
		policy  Policy
		wantErr bool
	}{
		{
			name:    "craft mode unlimited",
			policy:  Policy{Mode: RunModeCraft},
			wantErr: false,
		},
		{
			name:    "craft mode rejects duration limit",
			policy:  Policy{Mode: RunModeCraft, MaxDuration: time.Minute},
			wantErr: true,
		},
		{
			name:    "craft mode rejects request limit",
			policy:  Policy{Mode: RunModeCraft, MaxRequests: 10},
			wantErr: true,
		},
		{
			name:    "craft mode rejects spend limit",
			policy:  Policy{Mode: RunModeCraft, MaxSpendUSD: 1.5},
			wantErr: true,
		},
		{
			name:    "chore mode accepts circuit breakers",
			policy:  Policy{Mode: RunModeChore, MaxDuration: time.Hour, MaxRequests: 100, MaxSpendUSD: 5},
			wantErr: false,
		},
		{
			name:    "chore mode rejects negative request limit",
			policy:  Policy{Mode: RunModeChore, MaxRequests: -1},
			wantErr: true,
		},
		{
			name:    "craft mode rejects NaN spend limit",
			policy:  Policy{Mode: RunModeCraft, MaxSpendUSD: math.NaN()},
			wantErr: true,
		},
		{
			name:    "chore mode rejects +Inf spend limit",
			policy:  Policy{Mode: RunModeChore, MaxSpendUSD: math.Inf(1)},
			wantErr: true,
		},
		{
			name:    "chore mode rejects -Inf spend limit",
			policy:  Policy{Mode: RunModeChore, MaxSpendUSD: math.Inf(-1)},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestGateValidate(t *testing.T) {
	now := time.Now().UTC()
	for _, kind := range []GateKind{GateKindTaste, GateKindAccountability, GateKindMeatProxy} {
		g := Gate{
			ID:        "gate-1",
			RunID:     "run-1",
			Kind:      kind,
			Decision:  GateDecisionPending,
			CreatedAt: now,
		}
		if err := g.Validate(); err != nil {
			t.Fatalf("expected valid gate for kind %q: %v", kind, err)
		}
	}

	resolvedMissingTime := Gate{
		ID:        "gate-2",
		RunID:     "run-1",
		Kind:      GateKindTaste,
		Decision:  GateDecisionApproved,
		CreatedAt: now,
	}
	if err := resolvedMissingTime.Validate(); err == nil {
		t.Fatal("expected resolved gate without resolved_at to fail validation")
	}

	invalidKind := Gate{
		ID:        "gate-3",
		RunID:     "run-1",
		Kind:      GateKind("other"),
		Decision:  GateDecisionPending,
		CreatedAt: now,
	}
	if err := invalidKind.Validate(); err == nil {
		t.Fatal("expected invalid gate kind to fail validation")
	}
}

func TestEventAuditAndProviderSpecValidate(t *testing.T) {
	now := time.Now().UTC()
	ev := Event{
		ID:        "ev-1",
		RunID:     "run-1",
		Seq:       1,
		Type:      "proxy.request",
		Timestamp: now,
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("valid event failed: %v", err)
	}

	entry := AuditEntry{
		Timestamp: now,
		Actor:     "proxy",
		Action:    "forward",
		Outcome:   "allow",
	}
	if err := entry.Validate(); err != nil {
		t.Fatalf("valid audit entry failed: %v", err)
	}

	spec := ProviderSpec{
		Name:         "custom-gw",
		BaseURL:      "https://gateway.internal.example",
		AllowedPaths: []string{"POST /v1/chat/completions"},
		AuthHeader:   "Authorization",
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("valid provider spec failed: %v", err)
	}

	badUserinfo := spec
	badUserinfo.BaseURL = "https://user:pass@gateway.internal.example"
	if err := badUserinfo.Validate(); err == nil {
		t.Fatal("expected provider base_url with userinfo to fail validation")
	}
}

func TestRepoConfigValidate(t *testing.T) {
	valid := RepoConfig{
		Image:        "alpine:latest",
		Setup:        []string{"apk add --no-cache git"},
		Verify:       "./scripts/test",
		Harness:      "exec",
		AllowedPaths: []string{"internal/**"},
		DeniedPaths:  []string{".github/**"},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid RepoConfig failed: %v", err)
	}

	both := RepoConfig{Image: "alpine:latest", Dockerfile: "Dockerfile"}
	if err := both.Validate(); err == nil {
		t.Fatal("expected image+dockerfile conflict error")
	}

	escapeDF := RepoConfig{Dockerfile: "../outside/Dockerfile"}
	if err := escapeDF.Validate(); err == nil {
		t.Fatal("expected escaping dockerfile rejection")
	}

	absDF := RepoConfig{Dockerfile: "/etc/Dockerfile"}
	if err := absDF.Validate(); err == nil {
		t.Fatal("expected absolute dockerfile rejection")
	}

	badHarness := RepoConfig{Harness: "unknown"}
	if err := badHarness.Validate(); err == nil {
		t.Fatal("expected unsupported harness rejection")
	}

	for _, badImg := range []string{"-e", "--privileged", "alpine latest", "ghcr.io/org/app\n", "-v=/etc:/host"} {
		if err := (RepoConfig{Image: badImg}).Validate(); err == nil {
			t.Fatalf("expected invalid image rejection for %q", badImg)
		}
	}
	for _, okImg := range []string{"alpine:latest", "python:3.13-slim", "ghcr.io/org/oap-runner:v1.2@sha256:abcdef0123456789"} {
		if err := (RepoConfig{Image: okImg}).Validate(); err != nil {
			t.Fatalf("expected valid image %q, got %v", okImg, err)
		}
	}
	for _, badDF := range []string{".git/config", "sub/.git/Dockerfile", ".mcp.json", ".MCP.JSON", ".GIT/Dockerfile"} {
		if err := (RepoConfig{Dockerfile: badDF}).Validate(); err == nil {
			t.Fatalf("expected restricted dockerfile rejection for %q", badDF)
		}
	}
}
