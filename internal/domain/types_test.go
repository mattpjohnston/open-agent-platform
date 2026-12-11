package domain

import (
	"math"
	"strings"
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

	rejected := Gate{
		ID:         "gate-4",
		RunID:      "run-1",
		Kind:       GateKindTaste,
		Decision:   GateDecisionRejected,
		CreatedAt:  now,
		ResolvedAt: now,
	}
	if err := rejected.Validate(); err != nil {
		t.Fatalf("expected resolved rejected gate to pass: %v", err)
	}
}

func TestEventAuditAndProviderSpecValidate(t *testing.T) {
	now := time.Now().UTC()
	ev := Event{
		ID:        "ev-1",
		RunID:     "run-1",
		Seq:       0,
		Type:      "proxy.request",
		Timestamp: now,
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("valid zero-seq event failed: %v", err)
	}
	negEv := ev
	negEv.Seq = -1
	if err := negEv.Validate(); err == nil {
		t.Fatal("expected negative event seq to fail validation")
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
		BaseURL:      "http://gateway.internal.example",
		AllowedPaths: []string{"POST /v1/chat/completions"},
		AuthHeader:   "Authorization",
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("valid http provider spec failed: %v", err)
	}
	specHTTPS := spec
	specHTTPS.BaseURL = "https://gateway.internal.example"
	if err := specHTTPS.Validate(); err != nil {
		t.Fatalf("valid https provider spec failed: %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*ProviderSpec)
	}{
		{"blank name", func(s *ProviderSpec) { s.Name = "  " }},
		{"missing scheme", func(s *ProviderSpec) { s.BaseURL = "gateway.internal.example/v1" }},
		{"missing host", func(s *ProviderSpec) { s.BaseURL = "https:///v1" }},
		{"bad parse", func(s *ProviderSpec) { s.BaseURL = "://bad" }},
		{"ftp scheme", func(s *ProviderSpec) { s.BaseURL = "ftp://gateway.internal.example" }},
		{"empty allowed_paths", func(s *ProviderSpec) { s.AllowedPaths = nil }},
		{"blank allowed_path", func(s *ProviderSpec) { s.AllowedPaths = []string{"POST /v1/ok", "   "} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := spec
			cp.AllowedPaths = append([]string(nil), spec.AllowedPaths...)
			tc.mutate(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected invalid ProviderSpec (%s) to fail", tc.name)
			}
		})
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
	acpCfg := valid
	acpCfg.Harness = "acp"
	if err := acpCfg.Validate(); err != nil {
		t.Fatalf("valid acp RepoConfig failed: %v", err)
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

	maxImg := "a" + strings.Repeat("b", 255)
	if err := (RepoConfig{Image: maxImg}).Validate(); err != nil {
		t.Fatalf("expected 256-char OCI ref to pass, got %v", err)
	}
	for _, badImg := range []string{
		"-e", "--privileged", "alpine latest", "ghcr.io/org/app\n", "-v=/etc:/host",
		"0abc/..def", "a" + strings.Repeat("b", 256), "!bad", "`bad", "@bad", "[bad", "a!b", "a`b", "a@!",
	} {
		if err := (RepoConfig{Image: badImg}).Validate(); err == nil {
			t.Fatalf("expected invalid image rejection for %q", badImg)
		}
	}
	for _, okImg := range []string{
		"a", "z", "A", "Z", "0", "9",
		"alpine:latest", "python:3.13-slim", "9ghcr.io/Org_Name/oap-runner:v1.2@sha256:abcdef0123456789",
	} {
		if err := (RepoConfig{Image: okImg}).Validate(); err != nil {
			t.Fatalf("expected valid image %q, got %v", okImg, err)
		}
	}
	for _, badDF := range []string{".git/config", "sub/.git/Dockerfile", ".mcp.json", ".MCP.JSON", ".GIT/Dockerfile"} {
		if err := (RepoConfig{Dockerfile: badDF}).Validate(); err == nil {
			t.Fatalf("expected restricted dockerfile rejection for %q", badDF)
		}
	}
	for _, badOther := range []RepoConfig{
		{Verify: "echo hi\nrm -rf /"},
		{Harness: "exec\x00"},
		{Dockerfile: "Docker\rfile"},
		{Setup: []string{"  "}},
		{Setup: []string{"echo\x00hi"}},
		{AllowedPaths: []string{"  "}},
		{AllowedPaths: []string{"a/../b"}},
		{AllowedPaths: []string{"a\nb"}},
		{DeniedPaths: []string{""}},
		{DeniedPaths: []string{"../secret"}},
		{DeniedPaths: []string{"a\rb"}},
	} {
		if err := badOther.Validate(); err == nil {
			t.Fatalf("expected invalid RepoConfig %+v to fail", badOther)
		}
	}
}

func TestRunLifecycleStateMachineAndRefinements(t *testing.T) {
	now := time.Now().UTC()

	for _, status := range []RunStatus{RunStatusPending, RunStatusRunning, RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked} {
		wantTerminal := status == RunStatusSucceeded || status == RunStatusFailed || status == RunStatusCancelled || status == RunStatusBlocked
		if status.IsTerminal() != wantTerminal {
			t.Fatalf("RunStatus(%q).IsTerminal() = %v, want %v", status, status.IsTerminal(), wantTerminal)
		}
		for _, next := range []RunStatus{RunStatusPending, RunStatusRunning, RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked} {
			got := status.CanTransitionTo(next)
			if status.IsTerminal() && got {
				t.Fatalf("terminal status %q must not transition to %q", status, next)
			}
		}
	}
	if RunStatusPending.CanTransitionTo(RunStatusSucceeded) {
		t.Fatal("pending must not transition directly to succeeded")
	}
	if !RunStatusPending.CanTransitionTo(RunStatusRunning) || !RunStatusRunning.CanTransitionTo(RunStatusSucceeded) {
		t.Fatal("expected pending->running->succeeded to be allowed")
	}
	if RunStatusRunning.CanTransitionTo(RunStatusPending) {
		t.Fatal("running must not regress to pending")
	}
	if RunStatusRunning.CanTransitionTo(RunStatus("bogus")) {
		t.Fatal("unknown target status must be rejected")
	}

	r := Run{
		ID:        "run-1",
		Mode:      RunModeCraft,
		Status:    RunStatusPending,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := r.TransitionTo(RunStatusRunning, now.Add(time.Second)); err != nil {
		t.Fatalf("pending->running failed: %v", err)
	}
	if r.Status != RunStatusRunning {
		t.Fatalf("expected running, got %q", r.Status)
	}
	if err := r.TransitionTo(RunStatusBlocked, now.Add(2*time.Second)); err != nil {
		t.Fatalf("running->blocked failed: %v", err)
	}
	if err := r.TransitionTo(RunStatusSucceeded, now.Add(3*time.Second)); err == nil {
		t.Fatal("expected error transitioning from terminal blocked status")
	}
	if err := (*Run)(nil).TransitionTo(RunStatusRunning, now); err == nil {
		t.Fatal("expected error transitioning nil Run")
	}
	if err := r.TransitionTo(RunStatusBlocked, time.Time{}); err == nil {
		t.Fatal("expected error on zero timestamp")
	}

	if id, err := NewRunID("run-abc_1.2"); err != nil || id.String() != "run-abc_1.2" {
		t.Fatalf("valid NewRunID failed: id=%v err=%v", id, err)
	}
	for _, goodID := range []string{
		"a", "z", "A", "Z", "0", "9",
		"a" + "zAZ09._-",
		strings.Repeat("a", 64),
	} {
		if _, err := NewRunID(goodID); err != nil {
			t.Fatalf("expected valid RunID %q, got %v", goodID, err)
		}
	}
	for _, badID := range []string{
		"", "../x", "run/1", "-leading", "run..1",
		strings.Repeat("a", 65),
		"`0", "{0", "@0", "[0", "/0", ":0",
		"a`", "a{", "a@", "a[", "a/", "a:",
	} {
		if _, err := NewRunID(badID); err == nil {
			t.Fatalf("expected invalid RunID %q to fail", badID)
		}
	}

	if rel, err := NewSafeRelPath("./docker/Dockerfile.oap"); err != nil || rel.String() != "docker/Dockerfile.oap" {
		t.Fatalf("valid SafeRelPath failed: rel=%v err=%v", rel, err)
	}
	if rel, err := NewSafeRelPath("sub dir/Dockerfile"); err != nil || rel.String() != "sub dir/Dockerfile" {
		t.Fatalf("valid SafeRelPath with space failed: rel=%v err=%v", rel, err)
	}
	for _, badPath := range []string{"", ".", "../x", "/abs", "dir\\file", ".git/x", "sub/.MCP.JSON", "a\x00b", "a\x1fb", "a\x7fb"} {
		if _, err := NewSafeRelPath(badPath); err == nil {
			t.Fatalf("expected invalid SafeRelPath %q to fail", badPath)
		}
	}

	craft := CraftPolicy()
	cp := craft.Policy()
	if cp.Mode != RunModeCraft || cp.MaxDuration != 0 || cp.MaxRequests != 0 || cp.MaxSpendUSD != 0 || cp.Validate() != nil {
		t.Fatalf("expected valid unlimited craft mode policy, got %+v", cp)
	}
	if _, err := ChorePolicy(time.Minute, 10, 2.5); err != nil {
		t.Fatalf("expected valid ChorePolicy: %v", err)
	}
	if _, err := NewValidPolicy(Policy{Mode: RunModeCraft, MaxRequests: 1}); err == nil {
		t.Fatal("expected Craft policy with limit to fail")
	}
}
