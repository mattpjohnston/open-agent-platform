package domain_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestVerifyEvidenceValidate(t *testing.T) {
	validSHA := strings.Repeat("a", 64)

	cases := []struct {
		name    string
		ev      domain.VerifyEvidence
		wantErr bool
	}{
		{
			name: "unverified_empty",
			ev:   domain.VerifyEvidence{},
		},
		{
			name: "unverified_with_base_and_sha",
			ev: domain.VerifyEvidence{
				BaseCommit:  "abc1234",
				PatchSHA256: validSHA,
			},
		},
		{
			name: "verified_complete",
			ev: domain.VerifyEvidence{
				Runner:      "docker",
				BaseCommit:  "abc1234",
				PatchSHA256: validSHA,
				Command:     "go test ./...",
				Verified:    true,
			},
		},
		{
			name: "verified_missing_runner",
			ev: domain.VerifyEvidence{
				BaseCommit:  "abc1234",
				PatchSHA256: validSHA,
				Command:     "go test ./...",
				Verified:    true,
			},
			wantErr: true,
		},
		{
			name: "verified_bad_sha_uppercase",
			ev: domain.VerifyEvidence{
				Runner:      "docker",
				BaseCommit:  "abc1234",
				PatchSHA256: strings.Repeat("A", 64),
				Command:     "go test ./...",
				Verified:    true,
			},
			wantErr: true,
		},
		{
			name: "control_char_in_runner",
			ev: domain.VerifyEvidence{
				Runner: "docker\n",
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.ev.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("expected validation error for %+v", tc.ev)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestMonotonicPublishPolicyHelpers(t *testing.T) {
	baseBudget := &domain.PacingBudget{MaxPendingPerHuman: 3, MaxOutboundPerChannelHour: 2}
	looserCaller := &domain.PacingBudget{MaxPendingPerHuman: 10, MaxOutboundPerChannelHour: 10}
	stricterCaller := &domain.PacingBudget{MaxPendingPerHuman: 1, MaxOutboundPerChannelHour: 5}

	gotLooser := domain.TightenPacingBudget(baseBudget, looserCaller)
	if gotLooser.MaxPendingPerHuman != 3 || gotLooser.MaxOutboundPerChannelHour != 2 {
		t.Fatalf("looser caller must not weaken base budget, got %+v", gotLooser)
	}
	gotStricter := domain.TightenPacingBudget(baseBudget, stricterCaller)
	if gotStricter.MaxPendingPerHuman != 1 || gotStricter.MaxOutboundPerChannelHour != 2 {
		t.Fatalf("expected monotonic min positive limits (1,2), got %+v", gotStricter)
	}
	if domain.TightenPacingBudget(nil, nil) != nil {
		t.Fatal("expected nil budget when both inputs are nil")
	}

	denied := domain.MergeDeniedPaths([]string{"secrets/**", " .env "}, []string{".env", "infra/**"})
	if !slices.Equal(denied, []string{"secrets/**", ".env", "infra/**"}) {
		t.Fatalf("unexpected merged denied paths: %v", denied)
	}

	cmds := domain.ComposeVerifyCommands("go test ./...", " ", "go test ./...", "go vet ./...")
	if !slices.Equal(cmds, []string{"go test ./...", "go vet ./..."}) {
		t.Fatalf("unexpected composed verify commands: %v", cmds)
	}
}
