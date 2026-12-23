package domain_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func validBaseWebhookRule(event domain.WebhookEventType) domain.WebhookRule {
	rule := domain.WebhookRule{
		ID:                        "rule-" + string(event),
		Event:                     event,
		Repos:                     []string{"mattpjohnston/open-agent-platform"},
		AllowedAuthorAssociations: []domain.AuthorAssociation{domain.AuthorAssociationOwner, domain.AuthorAssociationMember},
		Mode:                      domain.RunModeChore,
		Profile:                   "steward",
		Harness:                   "exec",
		Command:                   []string{"/bin/sh", "-c", "echo ok"},
		PromptTemplate:            "Handle {{event}} #{{number}} on {{repo}} by {{sender}}: {{title}} | {{body}}",
	}
	switch event {
	case domain.WebhookEventIssues:
		rule.Actions = []string{"opened", "labeled"}
		rule.Labels = []string{"oap-fix"}
	case domain.WebhookEventIssueComment:
		rule.Actions = []string{"created"}
		rule.CommandPrefix = "/oap"
		rule.AllowedCommands = []string{"fix", "review"}
		rule.PromptTemplate = "Command {{command}} ({{command_args}}) on {{repo}}#{{number}} by {{sender}}"
	case domain.WebhookEventPullRequestReviewComment:
		rule.Actions = []string{"created"}
		rule.PromptTemplate = "Review {{path}}@{{commit_id}} on {{repo}}#{{number}}: {{body}}"
	}
	return rule
}

func TestWebhookRoutingPolicyValidationFailClosed(t *testing.T) {
	t.Parallel()

	goodPol := domain.WebhookRoutingPolicy{
		Rules: []domain.WebhookRule{
			validBaseWebhookRule(domain.WebhookEventIssues),
			validBaseWebhookRule(domain.WebhookEventIssueComment),
			validBaseWebhookRule(domain.WebhookEventPullRequestReviewComment),
		},
	}
	if err := goodPol.Validate(); err != nil {
		t.Fatalf("expected valid multi-rule policy to pass, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func() domain.WebhookRoutingPolicy
	}{
		{
			name:   "empty rules",
			mutate: func() domain.WebhookRoutingPolicy { return domain.WebhookRoutingPolicy{} },
		},
		{
			name: "duplicate rule IDs",
			mutate: func() domain.WebhookRoutingPolicy {
				r1 := validBaseWebhookRule(domain.WebhookEventIssues)
				r2 := validBaseWebhookRule(domain.WebhookEventIssueComment)
				r2.ID = r1.ID
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r1, r2}}
			},
		},
		{
			name: "invalid rule id",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.ID = "../bad"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "unsupported event type",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Event = domain.WebhookEventType("push")
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "empty actions allowlist",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Actions = nil
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "invalid action for event",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssueComment)
				r.Actions = []string{"labeled"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "duplicate actions",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Actions = []string{"opened", "opened"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "empty repos allowlist",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Repos = nil
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "wildcard repo rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Repos = []string{"*/*"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "duplicate repo case-insensitive",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Repos = []string{"Org/Repo", "org/repo"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "empty actor allowlists (both senders and associations empty)",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.AllowedSenders = nil
				r.AllowedAuthorAssociations = nil
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "wildcard sender rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.AllowedSenders = []string{"*"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "invalid sender double hyphen",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.AllowedSenders = []string{"bad--user"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "unknown author association rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.AllowedAuthorAssociations = []domain.AuthorAssociation{"ADMIN"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "labels rejected on pull_request_review_comment",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventPullRequestReviewComment)
				r.Labels = []string{"oap"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "empty worker_label value rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.WorkerLabels = map[string]string{"tier": ""}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "whitespace worker_label value rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.WorkerLabels = map[string]string{"tier": "   "}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "padded worker_label key or value rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.WorkerLabels = map[string]string{"tier": " fast"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "worker_label key containing equals rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.WorkerLabels = map[string]string{"a=b": "c"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "explicitly empty allowed_senders slice rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.AllowedSenders = []string{}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "explicitly empty allowed_author_associations slice rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.AllowedSenders = []string{"alice"}
				r.AllowedAuthorAssociations = []domain.AuthorAssociation{}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "explicitly empty labels slice rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Labels = []string{}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "explicitly empty allowed_commands slice rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssueComment)
				r.AllowedCommands = []string{}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "wildcard label rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Labels = []string{"*"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "command_prefix rejected on issues",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.CommandPrefix = "/oap"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "issue_comment requires command_prefix",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssueComment)
				r.CommandPrefix = ""
				r.AllowedCommands = nil
				r.PromptTemplate = "Handle {{repo}}#{{number}}"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "command_prefix must start with slash",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssueComment)
				r.CommandPrefix = "oap"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "allowed_commands without command_prefix",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventPullRequestReviewComment)
				r.AllowedCommands = []string{"fix"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "invalid mode rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Mode = domain.RunMode("turbo")
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "invalid harness rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.Harness = "shell"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "template interpolation in static command rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssueComment)
				r.Command = []string{"/bin/sh", "-c", "echo {{command_args}}"}
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "repo_template traversal rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.RepoTemplate = "/srv/../etc/{{repo_name}}"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "repo_template untrusted variable rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.RepoTemplate = "/srv/repos/{{title}}"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "prompt_template unknown variable rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.PromptTemplate = "Leak {{env_secret}}"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "prompt_template review path disallowed on issues",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.PromptTemplate = "Inspect {{path}}"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "prompt_template unclosed placeholder rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.PromptTemplate = "Hello {{repo"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
		{
			name: "prompt_template stray closing delimiter rejected",
			mutate: func() domain.WebhookRoutingPolicy {
				r := validBaseWebhookRule(domain.WebhookEventIssues)
				r.PromptTemplate = "Hello }} world"
				return domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{r}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol := tc.mutate()
			if err := pol.Validate(); err == nil {
				t.Fatalf("expected policy %q to fail validation", tc.name)
			}
		})
	}
}

func TestWebhookEvaluateAllEventsAndFailClosedAuth(t *testing.T) {
	t.Parallel()

	issueRule := validBaseWebhookRule(domain.WebhookEventIssues)
	issueRule.RepoTemplate = "/srv/repos/{{repo_owner}}/{{repo_name}}"

	commentRule := validBaseWebhookRule(domain.WebhookEventIssueComment)
	commentRule.AllowedAuthorAssociations = nil
	commentRule.AllowedSenders = []string{"MattPJohnston"} // only sender allowlist -> still requires trusted default association!
	commentRule.Mode = domain.RunModeCraft
	commentRule.WorkerLabels = map[string]string{"os": "linux"}

	reviewRule := validBaseWebhookRule(domain.WebhookEventPullRequestReviewComment)
	reviewRule.CommandPrefix = "/oap"
	reviewRule.AllowedCommands = []string{"address"}
	reviewRule.AllowedAuthorAssociations = []domain.AuthorAssociation{domain.AuthorAssociationCollaborator}

	explicitUntrustedRule := validBaseWebhookRule(domain.WebhookEventIssues)
	explicitUntrustedRule.ID = "rule-explicit-triage"
	explicitUntrustedRule.Actions = []string{"opened"}
	explicitUntrustedRule.Labels = []string{"triage-me"}
	explicitUntrustedRule.AllowedAuthorAssociations = []domain.AuthorAssociation{domain.AuthorAssociationFirstTimeContributor}

	pol := domain.WebhookRoutingPolicy{
		Rules: []domain.WebhookRule{issueRule, commentRule, reviewRule, explicitUntrustedRule},
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("policy validate: %v", err)
	}

	// 1. issues labeled matching rule -> allowed when sender matches author; RepoTemplate rendered safely, labels attached.
	dec := pol.Evaluate(domain.WebhookEvent{
		DeliveryID:        "deliv-issues-1",
		Event:             domain.WebhookEventIssues,
		Action:            "labeled",
		Repo:              "MattPJohnston/open-agent-platform",
		Sender:            "mattpjohnston",
		AuthorLogin:       "mattpjohnston",
		AuthorAssociation: domain.AuthorAssociationOwner,
		Number:            81,
		Title:             "Add webhook routing\nwith newline",
		Body:              "Please handle {{repo}} literally without re-expansion",
		AddedLabel:        "OAP-FIX",
		IssueLabels:       []string{"oap-fix", "other"},
	})
	if !dec.Allowed || dec.RuleID != "rule-issues" {
		t.Fatalf("expected labeled issue to be allowed, got %+v", dec)
	}
	if dec.TargetRepo != "/srv/repos/MattPJohnston/open-agent-platform" {
		t.Fatalf("unexpected rendered repo target: %q", dec.TargetRepo)
	}
	if !strings.Contains(dec.Prompt, "Handle issues #81") || !strings.Contains(dec.Prompt, "Please handle {{repo}} literally") {
		t.Fatalf("unexpected rendered prompt (check single-pass non-reexpansion): %q", dec.Prompt)
	}
	if strings.Contains(dec.RunLabels["webhook_rule"], " ") || dec.RunLabels["webhook_profile"] != "steward" {
		t.Fatalf("unexpected run labels: %+v", dec.RunLabels)
	}

	// 1b. Association-only rule MUST NOT authorize a different triggering sender (labeled/edited/reopened)
	// or a payload with missing AuthorLogin based on the original author's OWNER association!
	for _, tc := range []struct {
		name        string
		action      string
		sender      string
		authorLogin string
	}{
		{name: "labeled by different sender", action: "labeled", sender: "triage-bob", authorLogin: "mattpjohnston"},
		{name: "labeled with missing author login", action: "labeled", sender: "mattpjohnston", authorLogin: ""},
		{name: "opened with different sender", action: "opened", sender: "triage-bob", authorLogin: "mattpjohnston"},
	} {
		deniedOther := pol.Evaluate(domain.WebhookEvent{
			DeliveryID:        "deliv-issues-other",
			Event:             domain.WebhookEventIssues,
			Action:            tc.action,
			Repo:              "mattpjohnston/open-agent-platform",
			Sender:            tc.sender,
			AuthorLogin:       tc.authorLogin,
			AuthorAssociation: domain.AuthorAssociationOwner,
			Number:            81,
			Title:             "Existing issue",
			AddedLabel:        "oap-fix",
			IssueLabels:       []string{"oap-fix"},
		})
		if deniedOther.Allowed || deniedOther.DenyReason != "sender_not_allowed" {
			t.Fatalf("%s: expected sender_not_allowed, got %+v", tc.name, deniedOther)
		}
	}

	// 2. issues labeled with UNRELATED added label must NOT match even if issue already carries oap-fix!
	unrelatedLabel := pol.Evaluate(domain.WebhookEvent{
		DeliveryID:        "deliv-issues-2",
		Event:             domain.WebhookEventIssues,
		Action:            "labeled",
		Repo:              "mattpjohnston/open-agent-platform",
		Sender:            "mattpjohnston",
		AuthorLogin:       "mattpjohnston",
		AuthorAssociation: domain.AuthorAssociationOwner,
		Number:            81,
		Title:             "Existing issue",
		AddedLabel:        "priority:low",
		IssueLabels:       []string{"oap-fix", "priority:low"},
	})
	if unrelatedLabel.Allowed || unrelatedLabel.DenyReason != "label_not_matched" {
		t.Fatalf("expected unrelated added label to fail closed, got %+v", unrelatedLabel)
	}

	// 3. issue_comment /oap fix by allowlisted sender with OWNER association -> allowed in Craft mode with worker labels.
	commentOK := pol.Evaluate(domain.WebhookEvent{
		DeliveryID:        "deliv-comment-1",
		Event:             domain.WebhookEventIssueComment,
		Action:            "created",
		Repo:              "mattpjohnston/open-agent-platform",
		Sender:            "mattpjohnston",
		AuthorLogin:       "mattpjohnston",
		AuthorAssociation: domain.AuthorAssociationOwner,
		Number:            42,
		Title:             "Fix flaky test",
		Body:              "\n  /oap fix --run-tests please\n\nExtra context line",
	})
	if !commentOK.Allowed || commentOK.RuleID != "rule-issue_comment" || commentOK.Mode != domain.RunModeCraft || commentOK.Subcommand != "fix" {
		t.Fatalf("expected valid /oap comment to pass, got %+v", commentOK)
	}
	if commentOK.WorkerLabels["os"] != "linux" || !strings.Contains(commentOK.Prompt, "Command fix (--run-tests please)") {
		t.Fatalf("unexpected comment decision: %+v", commentOK)
	}

	// 4. Same allowlisted sender with NONE or FIRST_TIME_CONTRIBUTOR or missing/unknown association -> DENIED fail-closed!
	for _, badAssoc := range []domain.AuthorAssociation{
		domain.AuthorAssociationNone,
		domain.AuthorAssociationFirstTimeContributor,
		domain.AuthorAssociationFirstTimer,
		domain.AuthorAssociationContributor,
		domain.AuthorAssociationMannequin,
		"",
		domain.AuthorAssociation("SUPERADMIN"),
	} {
		denied := pol.Evaluate(domain.WebhookEvent{
			DeliveryID:        "deliv-bad-assoc",
			Event:             domain.WebhookEventIssueComment,
			Action:            "created",
			Repo:              "mattpjohnston/open-agent-platform",
			Sender:            "mattpjohnston",
			AuthorAssociation: badAssoc,
			Number:            42,
			Body:              "/oap fix",
		})
		if denied.Allowed {
			t.Fatalf("association %q must fail closed when not explicitly configured, got %+v", badAssoc, denied)
		}
	}

	// 5. Explicitly configured FIRST_TIME_CONTRIBUTOR IS allowed only on the explicit rule.
	triageOK := pol.Evaluate(domain.WebhookEvent{
		DeliveryID:        "deliv-triage-1",
		Event:             domain.WebhookEventIssues,
		Action:            "opened",
		Repo:              "mattpjohnston/open-agent-platform",
		Sender:            "new-contrib",
		AuthorLogin:       "new-contrib",
		AuthorAssociation: domain.AuthorAssociationFirstTimeContributor,
		Number:            101,
		Title:             "Bug report",
		IssueLabels:       []string{"triage-me"},
	})
	if !triageOK.Allowed || triageOK.RuleID != "rule-explicit-triage" {
		t.Fatalf("expected explicitly allowed FIRST_TIME_CONTRIBUTOR rule to match, got %+v", triageOK)
	}

	// 6. pull_request_review_comment with valid SafeRelPath & CommitID -> allowed; traversal path -> DENIED!
	validSHA := strings.Repeat("ab", 20)
	revOK := pol.Evaluate(domain.WebhookEvent{
		DeliveryID:        "deliv-rev-1",
		Event:             domain.WebhookEventPullRequestReviewComment,
		Action:            "created",
		Repo:              "mattpjohnston/open-agent-platform",
		Sender:            "reviewer1",
		AuthorLogin:       "reviewer1",
		AuthorAssociation: domain.AuthorAssociationCollaborator,
		Number:            99,
		Title:             "PR title",
		Body:              "/oap address handle nil check",
		FilePath:          "internal/control/server.go",
		CommitID:          validSHA,
	})
	if !revOK.Allowed || !strings.Contains(revOK.Prompt, "Review internal/control/server.go@"+validSHA) {
		t.Fatalf("expected valid review comment to pass, got %+v", revOK)
	}
	for _, badPath := range []string{"../../etc/passwd", ".git/config", ".mcp.json", "/abs/path.go", ""} {
		revBad := pol.Evaluate(domain.WebhookEvent{
			DeliveryID:        "deliv-rev-bad",
			Event:             domain.WebhookEventPullRequestReviewComment,
			Action:            "created",
			Repo:              "mattpjohnston/open-agent-platform",
			Sender:            "reviewer1",
			AuthorAssociation: domain.AuthorAssociationCollaborator,
			Number:            99,
			Body:              "/oap address",
			FilePath:          badPath,
			CommitID:          validSHA,
		})
		if revBad.Allowed {
			t.Fatalf("expected unsafe review file path %q to be denied, got %+v", badPath, revBad)
		}
	}
}

func TestParseWebhookCommandAntiInjectionAndUTF8Bounds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		body      string
		wantMatch bool
		wantErr   bool
		wantSub   string
		wantArgs  string
	}{
		{name: "simple command", body: "/oap fix tests", wantMatch: true, wantSub: "fix", wantArgs: "tests"},
		{name: "leading blank line and up to 3 spaces", body: "\n   /oap   Review   pr  \nmore", wantMatch: true, wantSub: "review", wantArgs: "pr"},
		{name: "prefix only", body: "/oap", wantMatch: true, wantSub: "", wantArgs: ""},
		{name: "gfm 4-space indented code block rejected", body: "    /oap fix tests", wantMatch: false},
		{name: "gfm tab indented code block rejected", body: "\t/oap fix tests", wantMatch: false},
		{name: "gfm mixed space+tab 4-column code block rejected", body: "  \t/oap fix tests", wantMatch: false},
		{name: "prefix collision rejected", body: "/oapevil fix", wantMatch: false},
		{name: "blockquote rejected", body: "> /oap fix", wantMatch: false},
		{name: "code fence rejected", body: "```\n/oap fix\n```", wantMatch: false},
		{name: "mid-sentence rejected", body: "please do not run /oap fix", wantMatch: false},
		{name: "second-line command ignored", body: "hello\n/oap fix", wantMatch: false},
		{name: "shell metachar in subcommand rejected", body: "/oap fix;id", wantErr: true},
		{name: "control char rejected", body: "/oap fix \x07bell", wantErr: true},
		{name: "NUL byte rejected", body: "/oap fix\x00", wantErr: true},
		{name: "oversized command line rejected", body: "/oap fix " + strings.Repeat("a", domain.MaxWebhookCommandLineBytes), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, matched, err := domain.ParseWebhookCommand(tc.body, "/oap")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got parsed=%+v matched=%v", tc.body, parsed, matched)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if matched != tc.wantMatch {
				t.Fatalf("matched=%v want=%v (parsed=%+v)", matched, tc.wantMatch, parsed)
			}
			if matched && (parsed.Subcommand != tc.wantSub || parsed.Args != tc.wantArgs) {
				t.Fatalf("got sub=%q args=%q, want sub=%q args=%q", parsed.Subcommand, parsed.Args, tc.wantSub, tc.wantArgs)
			}
		})
	}

	// Verify GitHub Enterprise Managed Users (EMU) logins with underscore shortcodes
	// are accepted alongside standard and [bot] logins, while malformed separators fail closed.
	for _, validLogin := range []string{"mona-cat_octo", "alice", "dependabot[bot]", "emu_user_1[bot]"} {
		if !domain.IsValidGitHubLogin(validLogin) {
			t.Fatalf("expected valid GitHub login %q to be accepted", validLogin)
		}
	}
	for _, invalidLogin := range []string{"_leading", "trailing_", "double__under", "mix-_sep", "mix_-sep", "-lead", "trail-", "a--b", "bad.user", "*"} {
		if domain.IsValidGitHubLogin(invalidLogin) {
			t.Fatalf("expected invalid GitHub login %q to be rejected", invalidLogin)
		}
	}

	// Verify UTF-8 multi-byte title/body truncation never produces invalid UTF-8 sequences.
	rule := validBaseWebhookRule(domain.WebhookEventIssues)
	rule.Labels = nil
	pol := domain.WebhookRoutingPolicy{Rules: []domain.WebhookRule{rule}}
	longUTF8 := strings.Repeat("🚀", 200)
	dec := pol.Evaluate(domain.WebhookEvent{
		DeliveryID:        "deliv-utf8-1",
		Event:             domain.WebhookEventIssues,
		Action:            "opened",
		Repo:              "mattpjohnston/open-agent-platform",
		Sender:            "mattpjohnston",
		AuthorLogin:       "mattpjohnston",
		AuthorAssociation: domain.AuthorAssociationOwner,
		Number:            7,
		Title:             longUTF8,
		Body:              strings.Repeat("日本語", 2000),
	})
	if !dec.Allowed || !utf8.ValidString(dec.Prompt) {
		t.Fatalf("expected valid UTF-8 prompt, allowed=%v validUTF8=%v", dec.Allowed, utf8.ValidString(dec.Prompt))
	}
}

func TestPropertyWebhookAuthorizationMonotonicFailClosed(t *testing.T) {
	t.Parallel()

	pol := domain.WebhookRoutingPolicy{
		Rules: []domain.WebhookRule{
			{
				ID:                        "strict-comment",
				Event:                     domain.WebhookEventIssueComment,
				Actions:                   []string{"created"},
				Repos:                     []string{"org/allowed-repo"},
				AllowedSenders:            []string{"alice", "bob"},
				AllowedAuthorAssociations: []domain.AuthorAssociation{domain.AuthorAssociationOwner, domain.AuthorAssociationMember},
				CommandPrefix:             "/oap",
				AllowedCommands:           []string{"fix"},
				Command:                   []string{"true"},
				PromptTemplate:            "Run {{command}} on {{repo}}#{{number}}",
			},
		},
	}

	events := []domain.WebhookEventType{domain.WebhookEventIssues, domain.WebhookEventIssueComment, domain.WebhookEventPullRequestReviewComment, "push"}
	actions := []string{"created", "edited", "opened", "deleted"}
	repos := []string{"org/allowed-repo", "org/other-repo", "../evil", ""}
	senders := []string{"alice", "eve", "alice[bot]", ""}
	assocs := []domain.AuthorAssociation{
		domain.AuthorAssociationOwner,
		domain.AuthorAssociationMember,
		domain.AuthorAssociationCollaborator,
		domain.AuthorAssociationFirstTimeContributor,
		domain.AuthorAssociationNone,
		"",
		"UNKNOWN",
	}
	bodies := []string{"/oap fix now", "/oap deploy", "not a command", "> /oap fix"}

	for _, ev := range events {
		for _, act := range actions {
			for _, repo := range repos {
				for _, sender := range senders {
					for _, assoc := range assocs {
						for _, body := range bodies {
							dec := pol.Evaluate(domain.WebhookEvent{
								DeliveryID:        "prop-1",
								Event:             ev,
								Action:            act,
								Repo:              repo,
								Sender:            sender,
								AuthorAssociation: assoc,
								Number:            1,
								Body:              body,
							})
							want := ev == domain.WebhookEventIssueComment &&
								act == "created" &&
								repo == "org/allowed-repo" &&
								sender == "alice" &&
								(assoc == domain.AuthorAssociationOwner || assoc == domain.AuthorAssociationMember) &&
								body == "/oap fix now"
							if dec.Allowed != want {
								t.Fatalf("mismatch for (%s,%s,%s,%s,%s,%q): got allowed=%v (%s) want=%v",
									ev, act, repo, sender, assoc, body, dec.Allowed, dec.DenyReason, want)
							}
						}
					}
				}
			}
		}
	}
}
