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

	child := valid
	child.ID = "child-1"
	child.ParentRunID = "run-1"
	child.Depth = 1
	child.WorkerID = "worker-a"
	if err := child.Validate(); err != nil {
		t.Fatalf("valid child run rejected: %v", err)
	}

	negDepth := valid
	negDepth.Depth = -1
	if err := negDepth.Validate(); err == nil {
		t.Fatal("expected error for negative depth")
	}

	badParent := child
	badParent.ParentRunID = "../evil"
	if err := badParent.Validate(); err == nil {
		t.Fatal("expected error for invalid parent_run_id")
	}

	selfParent := child
	selfParent.ParentRunID = child.ID
	if err := selfParent.Validate(); err == nil {
		t.Fatal("expected error for self-parenting run")
	}

	zeroChildDepth := child
	zeroChildDepth.Depth = 0
	if err := zeroChildDepth.Validate(); err == nil {
		t.Fatal("expected error for child run with zero depth")
	}

	badWorker := valid
	badWorker.WorkerID = "../bad"
	if err := badWorker.Validate(); err == nil {
		t.Fatal("expected error for invalid worker_id")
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

func TestGovernanceTypesAndTransitions(t *testing.T) {
	now := time.Now().UTC()
	if id, err := NewGateID("gate-abc_1.2"); err != nil || id.String() != "gate-abc_1.2" {
		t.Fatalf("expected valid GateID, got %v err=%v", id, err)
	}
	for _, bad := range []string{"", "../gate", "gate/1", "-bad", "a..b"} {
		if _, err := NewGateID(bad); err == nil {
			t.Fatalf("expected invalid GateID %q to fail", bad)
		}
	}

	if GateDecisionPending.IsTerminal() {
		t.Fatal("pending gate decision must not be terminal")
	}
	if !GateDecisionApproved.IsTerminal() || !GateDecisionRejected.IsTerminal() {
		t.Fatal("approved and rejected gate decisions must be terminal")
	}
	if GateDecisionPending.CanTransitionTo(GateDecisionPending) || GateDecisionApproved.CanTransitionTo(GateDecisionRejected) {
		t.Fatal("illegal gate transition should be denied")
	}

	pendingWithTime := Gate{
		ID:         "gate-p1",
		RunID:      "run-1",
		Kind:       GateKindMeatProxy,
		Decision:   GateDecisionPending,
		CreatedAt:  now,
		ResolvedAt: now,
	}
	if err := pendingWithTime.Validate(); err == nil {
		t.Fatal("expected pending gate with non-zero resolved_at to fail validation")
	}

	g := Gate{
		ID:        "gate-r1",
		RunID:     "run-1",
		Kind:      GateKindMeatProxy,
		Decision:  GateDecisionPending,
		Assignee:  "matt",
		Channel:   "slack",
		Reason:    "missing sandbox self-service binary cache",
		CreatedAt: now,
	}
	if err := g.Resolve(GateDecisionApproved, "matt", "installed cache", now.Add(time.Minute)); err != nil {
		t.Fatalf("expected clean gate resolve: %v", err)
	}
	if g.Decision != GateDecisionApproved || g.ResolvedBy != "matt" {
		t.Fatalf("unexpected resolved gate state: %+v", g)
	}
	if err := g.Resolve(GateDecisionRejected, "matt", "flip", now.Add(2*time.Minute)); err == nil {
		t.Fatal("expected resolving already-resolved gate to fail")
	}
	if err := (*Gate)(nil).Resolve(GateDecisionApproved, "matt", "", now); err == nil {
		t.Fatal("expected nil gate resolve to fail")
	}

	if err := (PacingBudget{MaxPendingPerHuman: 5, MaxOutboundPerChannelHour: 10}).Validate(); err != nil {
		t.Fatalf("valid PacingBudget rejected: %v", err)
	}
	if err := (PacingBudget{MaxPendingPerHuman: -1}).Validate(); err == nil {
		t.Fatal("expected negative max_pending_per_human to fail")
	}

	validWindows := []PublishWindow{
		{},
		{Timezone: "UTC", Days: []string{"mon", "Friday"}, Start: "09:00", End: "17:30"},
		{Timezone: "UTC+05:30", Days: []string{"tue"}, Start: "22:00", End: "06:00"},
		{Timezone: "America/Los_Angeles", Days: []string{"wed", "thu"}},
	}
	for _, w := range validWindows {
		if err := w.Validate(); err != nil {
			t.Fatalf("expected valid PublishWindow %+v, got %v", w, err)
		}
	}
	invalidWindows := []PublishWindow{
		{Timezone: "../etc/UTC"},
		{Timezone: "America/Los Angeles"},
		{Days: []string{"funday"}},
		{Start: "09:00"},
		{End: "17:00"},
		{Start: "24:00", End: "01:00"},
		{Start: "09:60", End: "17:00"},
		{Start: "09:00", End: "09:00"},
	}
	for _, w := range invalidWindows {
		if err := w.Validate(); err == nil {
			t.Fatalf("expected invalid PublishWindow %+v to fail", w)
		}
	}

	rc := RepoConfig{
		Harness:       "exec",
		AllowedPaths:  []string{"internal/**"},
		DeniedPaths:   []string{".github/**"},
		PacingBudget:  &PacingBudget{MaxPendingPerHuman: 3, MaxOutboundPerChannelHour: 6},
		PublishWindow: &PublishWindow{Timezone: "UTC", Start: "08:00", End: "18:00"},
	}
	if err := rc.Validate(); err != nil {
		t.Fatalf("valid RepoConfig with governance rejected: %v", err)
	}
	rcDotName := rc
	rcDotName.AllowedPaths = []string{"internal/foo..bar.go"}
	if err := rcDotName.Validate(); err != nil {
		t.Fatalf("expected filename containing double dots to be valid glob pattern, got %v", err)
	}
	for _, badGlob := range []string{"/abs/*", "internal\\*.go", "internal//a.go", "../escape", "."} {
		rcBadGlob := rc
		rcBadGlob.AllowedPaths = []string{badGlob}
		if err := rcBadGlob.Validate(); err == nil {
			t.Fatalf("expected RepoConfig.Validate to reject invalid glob %q", badGlob)
		}
	}
	rcBad := rc
	rcBad.PacingBudget = &PacingBudget{MaxOutboundPerChannelHour: -2}
	if err := rcBad.Validate(); err == nil {
		t.Fatal("expected invalid PacingBudget inside RepoConfig to fail")
	}
	rcBadWin := rc
	rcBadWin.PublishWindow = &PublishWindow{Timezone: "UTC", Start: "25:00", End: "18:00"}
	if err := rcBadWin.Validate(); err == nil {
		t.Fatal("expected invalid PublishWindow inside RepoConfig to fail")
	}

	// Exhaustively cover status/decision defaults, weekday/clock/timezone parser edges,
	// PacingBudget zero vs negative asymmetry, and Gate.Validate/Resolve boundaries.
	bogusStatus := RunStatus("bogus")
	if bogusStatus.Valid() || bogusStatus.IsTerminal() || bogusStatus.CanTransitionTo(RunStatusRunning) {
		t.Fatal("expected unknown RunStatus to be non-valid, non-terminal, and unable to transition")
	}
	for _, term := range []RunStatus{RunStatusSucceeded, RunStatusFailed, RunStatusCancelled, RunStatusBlocked} {
		if !term.IsTerminal() || term.CanTransitionTo(RunStatusRunning) {
			t.Fatalf("expected %q to be terminal with no transitions", term)
		}
	}
	if RunStatusRunning.IsTerminal() {
		t.Fatal("expected running status to be non-terminal")
	}

	bogusDec := GateDecision("bogus")
	if bogusDec.Valid() || bogusDec.IsTerminal() || bogusDec.CanTransitionTo(GateDecisionApproved) {
		t.Fatal("expected unknown GateDecision to be non-valid and non-terminal")
	}

	zeroBudget := PacingBudget{}
	if err := zeroBudget.Validate(); err != nil {
		t.Fatalf("expected empty PacingBudget to be valid, got %v", err)
	}
	if err := (PacingBudget{MaxPendingPerHuman: -1}).Validate(); err == nil {
		t.Fatal("expected negative MaxPendingPerHuman to fail")
	}
	if err := (PacingBudget{MaxPendingPerHuman: 1}).Validate(); err != nil {
		t.Fatalf("expected positive MaxPendingPerHuman with 0 outbound to pass, got %v", err)
	}

	weekdayCases := map[string]time.Weekday{
		"mon":       time.Monday,
		"Monday":    time.Monday,
		"tue":       time.Tuesday,
		"tuesday":   time.Tuesday,
		"wed":       time.Wednesday,
		"wednesday": time.Wednesday,
		"thu":       time.Thursday,
		"thursday":  time.Thursday,
		"fri":       time.Friday,
		"friday":    time.Friday,
		"sat":       time.Saturday,
		"saturday":  time.Saturday,
		"sun":       time.Sunday,
		"sunday":    time.Sunday,
	}
	for rawDay, wantDay := range weekdayCases {
		if got, ok := ParseWeekday(rawDay); !ok || got != wantDay {
			t.Fatalf("ParseWeekday(%q) = (%v, %v), want (%v, true)", rawDay, got, ok, wantDay)
		}
	}
	if _, ok := ParseWeekday("holiday"); ok {
		t.Fatal("expected unknown weekday to fail")
	}

	for _, clk := range []struct {
		raw  string
		want int
		ok   bool
	}{
		{"00:00", 0, true},
		{"23:59", 23*60 + 59, true},
		{"9:00", 0, false},
		{"09:00:00", 0, false},
		{"09-00", 0, false},
		{"/0:00", 0, false},
		{":0:00", 0, false},
		{"0/:00", 0, false},
		{"0::00", 0, false},
		{"00:/0", 0, false},
		{"00::0", 0, false},
		{"00:0/", 0, false},
		{"00:0:", 0, false},
		{"24:00", 0, false},
		{"00:60", 0, false},
	} {
		got, ok := ParseClockMinutes(clk.raw)
		if ok != clk.ok || (ok && got != clk.want) {
			t.Fatalf("ParseClockMinutes(%q) = (%d, %v), want (%d, %v)", clk.raw, got, ok, clk.want, clk.ok)
		}
	}

	tzValid := []string{
		"Local",
		"UTC+00:00",
		"UTC-14:00",
		"+00:00",
		"-14:00",
		"UTC+14:00",
		strings.Repeat("a", 64),
		"America/Argentina/Buenos_Aires",
	}
	for _, tz := range tzValid {
		if err := (PublishWindow{Timezone: tz}).Validate(); err != nil {
			t.Fatalf("expected timezone %q valid, got %v", tz, err)
		}
	}
	tzInvalid := []string{
		strings.Repeat("a", 65),
		"/UTC",
		"UTC/",
		"America//Chicago",
		"America/Chi@cago",
		"UTC+14:01",
		"UTC+15:00",
		"UTC+00:60",
		"UTC+0/:00",
		"UTC+0::00",
		"UTC+00:/0",
		"UTC+00::0",
		"UTC+0a:00",
		"UTC+00:0a",
		"UTC*00:00",
		"+12:3",
		"+12-30",
	}
	for _, tz := range tzInvalid {
		if err := (PublishWindow{Timezone: tz}).Validate(); err == nil {
			t.Fatalf("expected invalid timezone %q to fail", tz)
		}
	}

	checkNow := time.Now().UTC()
	validGate := Gate{
		ID:        "gate-valid-1",
		RunID:     "run-valid-1",
		Kind:      GateKindTaste,
		Assignee:  "matt",
		Channel:   "github",
		Reason:    "review required",
		Decision:  GateDecisionPending,
		CreatedAt: checkNow,
	}
	if err := validGate.Validate(); err != nil {
		t.Fatalf("expected valid Gate, got %v", err)
	}
	badGates := []func(*Gate){
		func(g *Gate) { g.ID = "" },
		func(g *Gate) { g.RunID = "" },
		func(g *Gate) { g.Kind = GateKind("bad") },
		func(g *Gate) { g.Decision = GateDecision("bad") },
		func(g *Gate) { g.Assignee = "bad\x01" },
		func(g *Gate) { g.Channel = "bad\x7f" },
		func(g *Gate) { g.Reason = "bad\x00reason" },
		func(g *Gate) { g.ResolutionNote = "bad\x00note" },
		func(g *Gate) { g.ResolvedBy = "bad\x01user" },
		func(g *Gate) { g.CreatedAt = time.Time{} },
		func(g *Gate) { g.ResolvedAt = checkNow },
		func(g *Gate) { g.Decision = GateDecisionApproved; g.ResolvedAt = time.Time{} },
	}
	for i, mutateFn := range badGates {
		g := validGate
		mutateFn(&g)
		if err := g.Validate(); err == nil {
			t.Fatalf("expected invalid Gate case #%d to fail", i)
		}
	}

	var nilGate *Gate
	if err := nilGate.Resolve(GateDecisionApproved, "matt", "ok", checkNow); err == nil {
		t.Fatal("expected nil gate Resolve to fail")
	}
	if err := validGate.Resolve(GateDecisionPending, "matt", "ok", checkNow); err == nil {
		t.Fatal("expected resolving to non-terminal pending decision to fail")
	}
	if err := validGate.Resolve(GateDecision("bogus"), "matt", "ok", checkNow); err == nil {
		t.Fatal("expected resolving to bogus decision to fail")
	}
	if err := validGate.Resolve(GateDecisionApproved, "   ", "ok", checkNow); err == nil {
		t.Fatal("expected empty resolver actor to fail")
	}
	if err := validGate.Resolve(GateDecisionApproved, "matt\x01", "ok", checkNow); err == nil {
		t.Fatal("expected control character in resolver actor to fail")
	}
	if err := validGate.Resolve(GateDecisionApproved, "matt", "bad\x00", checkNow); err == nil {
		t.Fatal("expected NUL byte in resolution note to fail")
	}
	if err := validGate.Resolve(GateDecisionApproved, "matt", "ok", time.Time{}); err == nil {
		t.Fatal("expected zero timestamp in Resolve to fail")
	}
	if err := validGate.Resolve(GateDecisionApproved, "matt", "ok", checkNow); err != nil || validGate.ResolvedBy != "matt" || validGate.ResolvedAt.IsZero() {
		t.Fatalf("expected Resolve to transition pending->approved, got g=%+v err=%v", validGate, err)
	}
	if err := validGate.Resolve(GateDecisionRejected, "matt", "flip", checkNow); err == nil {
		t.Fatal("expected resolving already-resolved gate to fail")
	}
}
