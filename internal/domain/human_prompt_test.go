package domain_test

import (
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestHumanPromptChoiceValidationAndAnswerRules(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()

	prompt := domain.HumanPromptRequest{
		ID:          "prompt-1",
		SessionID:   "craft-1",
		Kind:        domain.HumanPromptKindChoice,
		Title:       "Choose deployment target",
		Description: "Pick one environment for verification.",
		AllowOther:  true,
		Options: []domain.HumanPromptOption{
			{ID: "staging", Label: "Staging", Description: "Isolated staging sandbox"},
			{ID: "local", Label: "Local", Description: "Loopback preview"},
		},
		Status:    domain.HumanPromptStatusPending,
		CreatedAt: now,
	}
	if err := prompt.Validate(); err != nil {
		t.Fatalf("expected valid choice prompt, got %v", err)
	}

	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{Selected: []string{"staging"}}); err != nil {
		t.Fatalf("expected valid single choice, got %v", err)
	}
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{OtherText: "custom-dev"}); err != nil {
		t.Fatalf("expected valid other text, got %v", err)
	}
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{Selected: []string{"staging", "local"}}); err == nil {
		t.Fatal("expected single-select to reject multiple selections")
	}
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{Selected: []string{"staging"}, OtherText: "extra"}); err == nil {
		t.Fatal("expected single-select to reject option + other text")
	}
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{Selected: []string{"unknown"}}); err == nil {
		t.Fatal("expected unknown option to fail")
	}
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{}); err == nil {
		t.Fatal("expected empty answer to fail")
	}

	prompt.MultiSelect = true
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{Selected: []string{"staging", "local"}, OtherText: "canary"}); err != nil {
		t.Fatalf("expected multi-select with other to pass, got %v", err)
	}
	prompt.AllowOther = false
	if err := prompt.ValidateAnswer(domain.HumanPromptAnswer{OtherText: "disallowed"}); err == nil {
		t.Fatal("expected disallowed other text to fail")
	}
}

func TestHumanPromptFormAndElicitationValidation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()

	form := domain.HumanPromptRequest{
		ID:        "prompt-form-1",
		SessionID: "craft-1",
		Kind:      domain.HumanPromptKindMCPElicitation,
		Title:     "Configure MCP deployment parameters",
		Source:    "mcp:deploy",
		Fields: []domain.HumanPromptField{
			{ID: "env", Label: "Environment", Type: domain.HumanPromptFieldSelect, Required: true, Options: []string{"dev", "staging"}},
			{ID: "dry_run", Label: "Dry Run", Type: domain.HumanPromptFieldBoolean, Required: true},
			{ID: "replicas", Label: "Replicas", Type: domain.HumanPromptFieldNumber, Required: false},
			{ID: "note", Label: "Note", Type: domain.HumanPromptFieldText, Required: false},
		},
		Status:    domain.HumanPromptStatusPending,
		CreatedAt: now,
	}
	if err := form.Validate(); err != nil {
		t.Fatalf("expected valid elicitation form, got %v", err)
	}

	good := domain.HumanPromptAnswer{Values: map[string]string{
		"env":      "staging",
		"dry_run":  "true",
		"replicas": "3",
		"note":     "rollout check",
	}}
	if err := form.ValidateAnswer(good); err != nil {
		t.Fatalf("expected valid form answer, got %v", err)
	}

	for name, bad := range map[string]domain.HumanPromptAnswer{
		"missing_required": {Values: map[string]string{"dry_run": "true"}},
		"bad_select":       {Values: map[string]string{"env": "prod", "dry_run": "true"}},
		"bad_bool":         {Values: map[string]string{"env": "dev", "dry_run": "yes"}},
		"bad_number":       {Values: map[string]string{"env": "dev", "dry_run": "false", "replicas": "abc"}},
		"unknown_field":    {Values: map[string]string{"env": "dev", "dry_run": "true", "extra": "1"}},
	} {
		if err := form.ValidateAnswer(bad); err == nil {
			t.Fatalf("case %s: expected validation error", name)
		}
	}
}
