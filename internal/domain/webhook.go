package domain

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// WebhookEventType enumerates supported GitHub/Forge webhook event types for declarative routing.
type WebhookEventType string

const (
	WebhookEventIssues                   WebhookEventType = "issues"
	WebhookEventIssueComment             WebhookEventType = "issue_comment"
	WebhookEventPullRequestReviewComment WebhookEventType = "pull_request_review_comment"
)

// Valid reports whether e is a supported declarative webhook event type.
func (e WebhookEventType) Valid() bool {
	switch e {
	case WebhookEventIssues, WebhookEventIssueComment, WebhookEventPullRequestReviewComment:
		return true
	default:
		return false
	}
}

// ValidAction reports whether action is an explicitly supported GitHub action for e.
func (e WebhookEventType) ValidAction(action string) bool {
	switch e {
	case WebhookEventIssues:
		switch action {
		case "opened", "edited", "reopened", "labeled":
			return true
		default:
			return false
		}
	case WebhookEventIssueComment, WebhookEventPullRequestReviewComment:
		switch action {
		case "created", "edited":
			return true
		default:
			return false
		}
	default:
		return false
	}
}

// AuthorAssociation enumerates recognized GitHub actor-to-repository relationship values.
type AuthorAssociation string

const (
	AuthorAssociationOwner                AuthorAssociation = "OWNER"
	AuthorAssociationMember               AuthorAssociation = "MEMBER"
	AuthorAssociationCollaborator         AuthorAssociation = "COLLABORATOR"
	AuthorAssociationContributor          AuthorAssociation = "CONTRIBUTOR"
	AuthorAssociationFirstTimeContributor AuthorAssociation = "FIRST_TIME_CONTRIBUTOR"
	AuthorAssociationFirstTimer           AuthorAssociation = "FIRST_TIMER"
	AuthorAssociationMannequin            AuthorAssociation = "MANNEQUIN"
	AuthorAssociationNone                 AuthorAssociation = "NONE"
)

// Valid reports whether a is a recognized GitHub author_association enum value.
func (a AuthorAssociation) Valid() bool {
	switch a {
	case AuthorAssociationOwner,
		AuthorAssociationMember,
		AuthorAssociationCollaborator,
		AuthorAssociationContributor,
		AuthorAssociationFirstTimeContributor,
		AuthorAssociationFirstTimer,
		AuthorAssociationMannequin,
		AuthorAssociationNone:
		return true
	default:
		return false
	}
}

// IsTrustedDefault reports whether a belongs to the fail-closed default trusted maintainer set
// (OWNER, MEMBER, COLLABORATOR). External/untrusted associations (NONE, FIRST_TIME_CONTRIBUTOR,
// FIRST_TIMER, CONTRIBUTOR, MANNEQUIN) return false unless explicitly configured on a rule.
func (a AuthorAssociation) IsTrustedDefault() bool {
	switch a {
	case AuthorAssociationOwner, AuthorAssociationMember, AuthorAssociationCollaborator:
		return true
	case AuthorAssociationContributor,
		AuthorAssociationFirstTimeContributor,
		AuthorAssociationFirstTimer,
		AuthorAssociationMannequin,
		AuthorAssociationNone:
		return false
	default:
		return false
	}
}

// CommitStatusState enumerates valid GitHub/Forge commit status feedback states.
type CommitStatusState string

const (
	CommitStatusPending CommitStatusState = "pending"
	CommitStatusSuccess CommitStatusState = "success"
	CommitStatusFailure CommitStatusState = "failure"
	CommitStatusError   CommitStatusState = "error"
)

// Valid reports whether s is a supported commit status state.
func (s CommitStatusState) Valid() bool {
	switch s {
	case CommitStatusPending, CommitStatusSuccess, CommitStatusFailure, CommitStatusError:
		return true
	default:
		return false
	}
}

const (
	// MaxWebhookRules bounds declarative webhook rules in one routing policy.
	MaxWebhookRules = 128
	// MaxWebhookCommandLineBytes bounds the parsed /oap command line in a comment.
	MaxWebhookCommandLineBytes = 512
	// MaxWebhookTitleBytes bounds sanitized issue/PR titles interpolated into prompts.
	MaxWebhookTitleBytes = 256
	// MaxWebhookBodyBytes bounds sanitized issue/comment bodies interpolated into prompts.
	MaxWebhookBodyBytes = 4096
	// MaxWebhookTemplateBytes bounds a declarative prompt template string so template +
	// bounded title/body/command_args stay safely below MaxWebhookRenderedPromptBytes.
	MaxWebhookTemplateBytes = 2048
	// MaxWebhookRenderedPromptBytes bounds the final rendered prompt passed to a run.
	MaxWebhookRenderedPromptBytes = 8192
)

// ParseGitHubRepoSlug validates a strict "owner/repo" slug without traversal, control chars, or wildcards.
func ParseGitHubRepoSlug(raw string) (owner, repo string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw || hasASCIIControlChars(trimmed) || strings.Contains(trimmed, "..") {
		return "", "", errors.New("github repo slug is invalid")
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("github repo slug must match owner/repo")
	}
	for _, seg := range parts {
		if len(seg) > 100 || strings.HasPrefix(seg, "-") || strings.HasPrefix(seg, ".") {
			return "", "", errors.New("github repo segment is invalid")
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			isOK := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-'
			if !isOK {
				return "", "", errors.New("github repo contains invalid characters")
			}
		}
	}
	return parts[0], parts[1], nil
}

// IsValidGitHubLogin reports whether raw is a syntactically valid GitHub user,
// Enterprise Managed User (EMU, e.g. "mona-cat_octo"), or app "[bot]" login.
func IsValidGitHubLogin(raw string) bool {
	if raw == "" || len(raw) > 64 || strings.TrimSpace(raw) != raw || hasASCIIControlChars(raw) {
		return false
	}
	base := strings.TrimSuffix(raw, "[bot]")
	if len(base) == 0 || len(base) > 39 {
		return false
	}
	if !isASCIIAlnum(base[0]) || !isASCIIAlnum(base[len(base)-1]) {
		return false
	}
	prevSep := false
	for i := 0; i < len(base); i++ {
		b := base[i]
		if b == '-' || b == '_' {
			if prevSep {
				return false
			}
			prevSep = true
			continue
		}
		if !isASCIIAlnum(b) {
			return false
		}
		prevSep = false
	}
	return true
}

// IsFullGitCommitSHA reports whether raw is a 40-char SHA-1 or 64-char SHA-256 hex commit digest.
func IsFullGitCommitSHA(raw string) bool {
	if len(raw) != 40 && len(raw) != 64 {
		return false
	}
	return isHexCommitSHA(raw)
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isValidWebhookLabel(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw || len(trimmed) > 100 || hasASCIIControlChars(raw) || trimmed == "*" {
		return false
	}
	return true
}

func isValidCommandPrefix(raw string) bool {
	if len(raw) < 2 || len(raw) > 32 || strings.TrimSpace(raw) != raw || raw[0] != '/' || hasASCIIControlChars(raw) {
		return false
	}
	for i := 1; i < len(raw); i++ {
		b := raw[i]
		if !isASCIIAlnum(b) && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func isValidCommandToken(raw string) bool {
	if len(raw) == 0 || len(raw) > 32 || strings.TrimSpace(raw) != raw || hasASCIIControlChars(raw) {
		return false
	}
	if !isASCIIAlnum(raw[0]) {
		return false
	}
	for i := 1; i < len(raw); i++ {
		b := raw[i]
		if !isASCIIAlnum(b) && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

// WebhookRule declaratively authorizes and maps one GitHub/Forge event class to a control-plane run.
type WebhookRule struct {
	ID                        string              `json:"id" yaml:"id"`
	Event                     WebhookEventType    `json:"event" yaml:"event"`
	Actions                   []string            `json:"actions" yaml:"actions"`
	Repos                     []string            `json:"repos" yaml:"repos"`
	AllowedSenders            []string            `json:"allowed_senders,omitempty" yaml:"allowed_senders,omitempty"`
	AllowedAuthorAssociations []AuthorAssociation `json:"allowed_author_associations,omitempty" yaml:"allowed_author_associations,omitempty"`
	Labels                    []string            `json:"labels,omitempty" yaml:"labels,omitempty"`
	CommandPrefix             string              `json:"command_prefix,omitempty" yaml:"command_prefix,omitempty"`
	AllowedCommands           []string            `json:"allowed_commands,omitempty" yaml:"allowed_commands,omitempty"`
	Mode                      RunMode             `json:"mode,omitempty" yaml:"mode,omitempty"`
	Profile                   string              `json:"profile,omitempty" yaml:"profile,omitempty"`
	Harness                   string              `json:"harness,omitempty" yaml:"harness,omitempty"`
	RepoTemplate              string              `json:"repo_template,omitempty" yaml:"repo_template,omitempty"`
	PromptTemplate            string              `json:"prompt_template" yaml:"prompt_template"`
	Command                   []string            `json:"command" yaml:"command"`
	WorkerLabels              map[string]string   `json:"worker_labels,omitempty" yaml:"worker_labels,omitempty"`
}

// WebhookRoutingPolicy holds an ordered set of fail-closed server-side webhook routing rules.
type WebhookRoutingPolicy struct {
	Rules []WebhookRule `json:"rules" yaml:"rules"`
}

// Validate enforces fail-closed invariants on the complete routing policy.
func (p WebhookRoutingPolicy) Validate() error {
	if len(p.Rules) == 0 {
		return errors.New("webhook routing policy must define at least one rule")
	}
	if len(p.Rules) > MaxWebhookRules {
		return errors.New("webhook routing policy exceeds maximum rule count")
	}
	seenIDs := make(map[string]struct{}, len(p.Rules))
	for _, r := range p.Rules {
		if err := r.Validate(); err != nil {
			return err
		}
		if _, dup := seenIDs[r.ID]; dup {
			return errors.New("webhook routing policy contains duplicate rule id")
		}
		seenIDs[r.ID] = struct{}{}
	}
	return nil
}

// Validate enforces fail-closed configuration invariants on a single WebhookRule.
func (r WebhookRule) Validate() error {
	if !isValidEntityID(r.ID) {
		return errors.New("webhook rule id is invalid")
	}
	if !r.Event.Valid() {
		return errors.New("webhook rule event is unsupported")
	}
	if len(r.Actions) == 0 {
		return errors.New("webhook rule actions allowlist must not be empty")
	}
	seenActions := make(map[string]struct{}, len(r.Actions))
	for _, act := range r.Actions {
		if !r.Event.ValidAction(act) {
			return errors.New("webhook rule action is invalid for event")
		}
		if _, dup := seenActions[act]; dup {
			return errors.New("webhook rule actions contain duplicate entry")
		}
		seenActions[act] = struct{}{}
	}

	if len(r.Repos) == 0 {
		return errors.New("webhook rule repos allowlist must not be empty")
	}
	seenRepos := make(map[string]struct{}, len(r.Repos))
	for _, repo := range r.Repos {
		if _, _, err := ParseGitHubRepoSlug(repo); err != nil {
			return errors.New("webhook rule repo allowlist entry must match owner/repo")
		}
		key := strings.ToLower(repo)
		if _, dup := seenRepos[key]; dup {
			return errors.New("webhook rule repos contain duplicate entry")
		}
		seenRepos[key] = struct{}{}
	}

	if r.AllowedSenders != nil && len(r.AllowedSenders) == 0 {
		return errors.New("webhook rule allowed_senders must not be explicitly empty")
	}
	if r.AllowedAuthorAssociations != nil && len(r.AllowedAuthorAssociations) == 0 {
		return errors.New("webhook rule allowed_author_associations must not be explicitly empty")
	}
	if len(r.AllowedSenders) == 0 && len(r.AllowedAuthorAssociations) == 0 {
		return errors.New("webhook rule must configure allowed_senders and/or allowed_author_associations")
	}
	seenSenders := make(map[string]struct{}, len(r.AllowedSenders))
	for _, sender := range r.AllowedSenders {
		if !IsValidGitHubLogin(sender) {
			return errors.New("webhook rule allowed_senders contains invalid login")
		}
		key := strings.ToLower(sender)
		if _, dup := seenSenders[key]; dup {
			return errors.New("webhook rule allowed_senders contains duplicate login")
		}
		seenSenders[key] = struct{}{}
	}
	seenAssocs := make(map[AuthorAssociation]struct{}, len(r.AllowedAuthorAssociations))
	for _, assoc := range r.AllowedAuthorAssociations {
		if !assoc.Valid() {
			return errors.New("webhook rule allowed_author_associations contains unknown association")
		}
		if _, dup := seenAssocs[assoc]; dup {
			return errors.New("webhook rule allowed_author_associations contains duplicate association")
		}
		seenAssocs[assoc] = struct{}{}
	}

	if r.Labels != nil && len(r.Labels) == 0 {
		return errors.New("webhook rule labels must not be explicitly empty")
	}
	if len(r.Labels) > 0 {
		if r.Event == WebhookEventPullRequestReviewComment {
			return errors.New("webhook rule labels filter is not supported for pull_request_review_comment")
		}
		seenLabels := make(map[string]struct{}, len(r.Labels))
		for _, lbl := range r.Labels {
			if !isValidWebhookLabel(lbl) {
				return errors.New("webhook rule labels contains invalid label")
			}
			key := strings.ToLower(lbl)
			if _, dup := seenLabels[key]; dup {
				return errors.New("webhook rule labels contains duplicate label")
			}
			seenLabels[key] = struct{}{}
		}
	}

	switch r.Event {
	case WebhookEventIssues:
		if r.CommandPrefix != "" {
			return errors.New("webhook rule command_prefix is not supported for issues events")
		}
	case WebhookEventIssueComment:
		if !isValidCommandPrefix(r.CommandPrefix) {
			return errors.New("webhook rule issue_comment requires a valid slash command_prefix")
		}
	case WebhookEventPullRequestReviewComment:
		if r.CommandPrefix != "" && !isValidCommandPrefix(r.CommandPrefix) {
			return errors.New("webhook rule command_prefix must be a valid slash prefix")
		}
	}

	if r.AllowedCommands != nil && len(r.AllowedCommands) == 0 {
		return errors.New("webhook rule allowed_commands must not be explicitly empty")
	}
	if len(r.AllowedCommands) > 0 {
		if r.CommandPrefix == "" {
			return errors.New("webhook rule allowed_commands requires command_prefix")
		}
		seenCmds := make(map[string]struct{}, len(r.AllowedCommands))
		for _, tok := range r.AllowedCommands {
			if !isValidCommandToken(tok) {
				return errors.New("webhook rule allowed_commands contains invalid command token")
			}
			key := strings.ToLower(tok)
			if _, dup := seenCmds[key]; dup {
				return errors.New("webhook rule allowed_commands contains duplicate token")
			}
			seenCmds[key] = struct{}{}
		}
	}

	if r.Mode != "" && !r.Mode.Valid() {
		return errors.New("webhook rule mode must be craft or chore")
	}
	if r.Profile != "" && !isValidEntityID(r.Profile) {
		return errors.New("webhook rule profile must be a valid identifier")
	}
	if r.Harness != "" && r.Harness != "exec" && r.Harness != "acp" {
		return errors.New("webhook rule harness must be exec or acp")
	}

	if len(r.Command) == 0 || strings.TrimSpace(r.Command[0]) == "" {
		return errors.New("webhook rule command must not be empty")
	}
	for _, arg := range r.Command {
		if strings.ContainsRune(arg, '\x00') || hasASCIIControlChars(arg) {
			return errors.New("webhook rule command contains control characters")
		}
		if strings.Contains(arg, "{{") || strings.Contains(arg, "}}") {
			return errors.New("webhook rule command must be static and cannot interpolate templates")
		}
	}

	for k, v := range r.WorkerLabels {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" ||
			k != strings.TrimSpace(k) || v != strings.TrimSpace(v) ||
			strings.ContainsRune(k, '=') ||
			hasASCIIControlChars(k) || hasASCIIControlChars(v) {
			return errors.New("webhook rule worker_labels must have non-empty trimmed keys and values")
		}
	}

	if r.RepoTemplate != "" {
		if err := validateRepoTemplate(r.RepoTemplate); err != nil {
			return err
		}
	}
	if err := validatePromptTemplate(r.PromptTemplate, r.Event, r.CommandPrefix != ""); err != nil {
		return err
	}
	return nil
}

// WebhookEvent is a parsed, normalized GitHub/Forge webhook delivery ready for pure policy evaluation.
type WebhookEvent struct {
	DeliveryID        string
	Event             WebhookEventType
	Action            string
	Repo              string
	Sender            string
	AuthorLogin       string
	AuthorAssociation AuthorAssociation
	Number            int
	Title             string
	Body              string
	AddedLabel        string
	IssueLabels       []string
	FilePath          string
	CommitID          string
}

// Validate checks structural and security invariants on a parsed WebhookEvent fail-closed.
func (e WebhookEvent) Validate() error {
	if _, err := NewTriggerID(e.DeliveryID); err != nil {
		return errors.New("invalid webhook delivery id")
	}
	if !e.Event.Valid() {
		return errors.New("unsupported webhook event type")
	}
	if !e.Event.ValidAction(e.Action) {
		return errors.New("unsupported webhook event action")
	}
	if _, _, err := ParseGitHubRepoSlug(e.Repo); err != nil {
		return errors.New("invalid webhook repository slug")
	}
	if !IsValidGitHubLogin(e.Sender) {
		return errors.New("invalid webhook sender login")
	}
	if e.AuthorLogin != "" && !IsValidGitHubLogin(e.AuthorLogin) {
		return errors.New("invalid webhook author login")
	}
	if !e.AuthorAssociation.Valid() {
		return errors.New("missing or unknown webhook author_association")
	}
	if e.Number <= 0 {
		return errors.New("webhook issue or pull request number must be positive")
	}
	if e.Event == WebhookEventIssues && e.Action == "labeled" {
		if !isValidWebhookLabel(e.AddedLabel) {
			return errors.New("labeled issues event missing valid label")
		}
	}
	if e.Event == WebhookEventPullRequestReviewComment {
		if _, err := NewSafeRelPath(e.FilePath); err != nil {
			return errors.New("review comment file path failed safety validation")
		}
		if e.CommitID != "" && !IsFullGitCommitSHA(e.CommitID) {
			return errors.New("review comment commit_id is invalid")
		}
	}
	return nil
}

// ParsedWebhookCommand represents a safely parsed slash command extracted from a comment body.
type ParsedWebhookCommand struct {
	Prefix     string
	Subcommand string
	Args       string
}

// ParseWebhookCommand strictly parses a slash command prefix on the first non-empty line of body.
// Blockquotes, code fences, mid-sentence mentions, prefix collisions (/oapevil), control chars,
// and oversized command lines fail closed.
func ParseWebhookCommand(body, prefix string) (ParsedWebhookCommand, bool, error) {
	if !isValidCommandPrefix(prefix) {
		return ParsedWebhookCommand{}, false, errors.New("invalid webhook command prefix")
	}
	if strings.ContainsRune(body, '\x00') {
		return ParsedWebhookCommand{}, false, errors.New("webhook comment body contains NUL byte")
	}
	firstLine := ""
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" {
			continue
		}
		// Reject GitHub Flavored Markdown indented code blocks (>=4 columns of leading spaces/tabs).
		indentCols := 0
		for i := 0; i < len(line); i++ {
			switch line[i] {
			case ' ':
				indentCols++
			case '\t':
				indentCols += 4 - (indentCols % 4)
			default:
				i = len(line)
			}
			if indentCols >= 4 {
				return ParsedWebhookCommand{}, false, nil
			}
		}
		firstLine = trimmed
		break
	}
	if firstLine == "" {
		return ParsedWebhookCommand{}, false, nil
	}
	if strings.HasPrefix(firstLine, ">") || strings.HasPrefix(firstLine, "```") || strings.HasPrefix(firstLine, "`") {
		return ParsedWebhookCommand{}, false, nil
	}
	if len(firstLine) > MaxWebhookCommandLineBytes {
		return ParsedWebhookCommand{}, false, errors.New("webhook command line exceeds maximum length")
	}
	if hasNonTabASCIIControlChars(firstLine) {
		return ParsedWebhookCommand{}, false, errors.New("webhook command line contains control characters")
	}
	if !strings.HasPrefix(firstLine, prefix) {
		return ParsedWebhookCommand{}, false, nil
	}
	rest := firstLine[len(prefix):]
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return ParsedWebhookCommand{}, false, nil
	}
	rest = strings.Trim(rest, " \t")
	if rest == "" {
		return ParsedWebhookCommand{Prefix: prefix}, true, nil
	}
	sub := rest
	args := ""
	if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
		sub = rest[:idx]
		args = strings.Trim(rest[idx:], " \t")
	}
	if !isValidCommandToken(sub) {
		return ParsedWebhookCommand{}, false, errors.New("invalid webhook subcommand token")
	}
	return ParsedWebhookCommand{
		Prefix:     prefix,
		Subcommand: strings.ToLower(sub),
		Args:       args,
	}, true, nil
}

// WebhookDecision describes the deterministic result of evaluating a WebhookRoutingPolicy.
type WebhookDecision struct {
	Allowed      bool
	DenyReason   string
	RuleID       string
	TargetRepo   string
	Mode         RunMode
	Profile      string
	Harness      string
	Command      []string
	Prompt       string
	WorkerLabels map[string]string
	RunLabels    map[string]string
	Subcommand   string
	MatchedLabel string
}

// Evaluate applies fail-closed allowlists and safe template rendering to ev in rule declaration order.
func (p WebhookRoutingPolicy) Evaluate(ev WebhookEvent) WebhookDecision {
	if err := p.Validate(); err != nil {
		return WebhookDecision{DenyReason: "invalid_routing_policy"}
	}
	if err := ev.Validate(); err != nil {
		return WebhookDecision{DenyReason: classifyEventValidationFailure(ev)}
	}

	bestRank := 0
	bestReason := "event_not_allowed"
	recordDeny := func(rank int, reason string) {
		if rank > bestRank {
			bestRank = rank
			bestReason = reason
		}
	}

	owner, repoName, _ := ParseGitHubRepoSlug(ev.Repo)
	senderMatchesAuthor := ev.AuthorLogin != "" && strings.EqualFold(ev.Sender, ev.AuthorLogin)
	cleanFilePath := ""
	if ev.Event == WebhookEventPullRequestReviewComment {
		safePath, _ := NewSafeRelPath(ev.FilePath)
		cleanFilePath = safePath.String()
	}
	for _, rule := range p.Rules {
		if rule.Event != ev.Event {
			continue
		}
		if !containsExact(rule.Actions, ev.Action) {
			recordDeny(1, "action_not_allowed")
			continue
		}
		if !containsFold(rule.Repos, ev.Repo) {
			recordDeny(2, "repo_not_allowed")
			continue
		}
		if !ruleAllowsAssociation(rule, ev.AuthorAssociation) {
			recordDeny(3, "association_not_allowed")
			continue
		}
		// author_association attests to AuthorLogin, not a different triggering Sender.
		// When Sender does not match AuthorLogin (e.g. labeled/reopened/edited by another actor,
		// or missing author login), require explicit sender allowlist authorization.
		if !senderMatchesAuthor && len(rule.AllowedSenders) == 0 {
			recordDeny(4, "sender_not_allowed")
			continue
		}
		if len(rule.AllowedSenders) > 0 && !containsFold(rule.AllowedSenders, ev.Sender) {
			recordDeny(4, "sender_not_allowed")
			continue
		}

		matchedLabel := ""
		if len(rule.Labels) > 0 {
			var ok bool
			matchedLabel, ok = matchRuleLabel(rule, ev)
			if !ok {
				recordDeny(5, "label_not_matched")
				continue
			}
		} else if ev.Event == WebhookEventIssues && ev.Action == "labeled" {
			matchedLabel = ev.AddedLabel
		}

		var parsedCmd ParsedWebhookCommand
		if rule.CommandPrefix != "" {
			cmd, matched, cerr := ParseWebhookCommand(ev.Body, rule.CommandPrefix)
			if cerr != nil {
				recordDeny(6, "command_invalid")
				continue
			}
			if !matched {
				recordDeny(6, "command_prefix_not_matched")
				continue
			}
			if len(rule.AllowedCommands) > 0 {
				if cmd.Subcommand == "" || !containsFold(rule.AllowedCommands, cmd.Subcommand) {
					recordDeny(7, "command_not_allowed")
					continue
				}
			}
			parsedCmd = cmd
		}

		targetRepo, rerr := renderRepoTemplate(rule.RepoTemplate, ev.Repo, owner, repoName)
		if rerr != nil {
			return WebhookDecision{DenyReason: "invalid_target_repo"}
		}

		vars := map[string]string{
			"event":              string(ev.Event),
			"action":             ev.Action,
			"repo":               ev.Repo,
			"repo_owner":         owner,
			"repo_name":          repoName,
			"sender":             ev.Sender,
			"author_association": string(ev.AuthorAssociation),
			"delivery_id":        ev.DeliveryID,
			"number":             strconv.Itoa(ev.Number),
			"title":              sanitizeSingleLineBounded(ev.Title, MaxWebhookTitleBytes),
			"body":               sanitizeSingleLineBounded(ev.Body, MaxWebhookBodyBytes),
			"profile":            rule.Profile,
			"rule_id":            rule.ID,
			"label":              matchedLabel,
			"command":            parsedCmd.Subcommand,
			"command_args":       sanitizeSingleLineBounded(parsedCmd.Args, MaxWebhookCommandLineBytes),
			"path":               cleanFilePath,
			"commit_id":          ev.CommitID,
		}
		promptRaw, perr := renderTemplateSinglePass(rule.PromptTemplate, vars, MaxWebhookRenderedPromptBytes)
		if perr != nil {
			return WebhookDecision{DenyReason: "prompt_render_failed"}
		}
		// Normalize final prompt to single-line UTF-8 without CR/LF/NUL so OAP_PROMPT
		// satisfies Docker, direct, and command sandbox environment invariants.
		prompt := sanitizeSingleLineBounded(promptRaw, MaxWebhookRenderedPromptBytes)
		if prompt == "" {
			return WebhookDecision{DenyReason: "prompt_render_failed"}
		}

		mode := rule.Mode
		if mode == "" {
			mode = RunModeChore
		}
		harness := rule.Harness
		if harness == "" {
			harness = "exec"
		}

		runLabels := map[string]string{
			"webhook_rule":               rule.ID,
			"webhook_event":              string(ev.Event),
			"webhook_action":             ev.Action,
			"webhook_repo":               ev.Repo,
			"webhook_sender":             ev.Sender,
			"webhook_author_association": string(ev.AuthorAssociation),
			"webhook_number":             strconv.Itoa(ev.Number),
		}
		if rule.Profile != "" {
			runLabels["webhook_profile"] = rule.Profile
		}
		if parsedCmd.Subcommand != "" {
			runLabels["webhook_command"] = parsedCmd.Subcommand
		}
		if matchedLabel != "" {
			runLabels["webhook_label"] = matchedLabel
		}
		if cleanFilePath != "" {
			runLabels["webhook_path"] = cleanFilePath
		}

		var workerLabels map[string]string
		if len(rule.WorkerLabels) > 0 {
			workerLabels = make(map[string]string, len(rule.WorkerLabels))
			for k, v := range rule.WorkerLabels {
				workerLabels[k] = v
			}
		}

		return WebhookDecision{
			Allowed:      true,
			RuleID:       rule.ID,
			TargetRepo:   targetRepo,
			Mode:         mode,
			Profile:      rule.Profile,
			Harness:      harness,
			Command:      append([]string(nil), rule.Command...),
			Prompt:       prompt,
			WorkerLabels: workerLabels,
			RunLabels:    runLabels,
			Subcommand:   parsedCmd.Subcommand,
			MatchedLabel: matchedLabel,
		}
	}

	return WebhookDecision{Allowed: false, DenyReason: bestReason}
}

func classifyEventValidationFailure(ev WebhookEvent) string {
	switch {
	case !ev.Event.Valid():
		return "event_not_allowed"
	case !ev.Event.ValidAction(ev.Action):
		return "action_not_allowed"
	case !ev.AuthorAssociation.Valid():
		return "association_not_allowed"
	case !IsValidGitHubLogin(ev.Sender):
		return "sender_not_allowed"
	default:
		if _, _, err := ParseGitHubRepoSlug(ev.Repo); err != nil {
			return "repo_not_allowed"
		}
		if ev.Event == WebhookEventPullRequestReviewComment {
			if _, err := NewSafeRelPath(ev.FilePath); err != nil {
				return "unsafe_review_path"
			}
		}
		return "invalid_event_payload"
	}
}

func ruleAllowsAssociation(rule WebhookRule, assoc AuthorAssociation) bool {
	if !assoc.Valid() {
		return false
	}
	if len(rule.AllowedAuthorAssociations) > 0 {
		for _, allowed := range rule.AllowedAuthorAssociations {
			if allowed == assoc {
				return true
			}
		}
		return false
	}
	return assoc.IsTrustedDefault()
}

func matchRuleLabel(rule WebhookRule, ev WebhookEvent) (string, bool) {
	if ev.Event == WebhookEventIssues && ev.Action == "labeled" {
		if containsFold(rule.Labels, ev.AddedLabel) {
			return ev.AddedLabel, true
		}
		return "", false
	}
	for _, lbl := range ev.IssueLabels {
		if containsFold(rule.Labels, lbl) {
			return lbl, true
		}
	}
	return "", false
}

func containsExact(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func validateRepoTemplate(tmpl string) error {
	if len(tmpl) > 256 || strings.TrimSpace(tmpl) == "" || hasASCIIControlChars(tmpl) {
		return errors.New("webhook rule repo_template is invalid")
	}
	if strings.Contains(tmpl, "..") || strings.ContainsRune(tmpl, '\\') || strings.HasPrefix(strings.TrimSpace(tmpl), "-") || strings.Contains(tmpl, "://") {
		return errors.New("webhook rule repo_template contains unsafe path or url syntax")
	}
	allowed := map[string]bool{
		"repo":       true,
		"repo_owner": true,
		"repo_name":  true,
	}
	if err := validateTemplatePlaceholders(tmpl, allowed); err != nil {
		return errors.New("webhook rule repo_template contains unsupported placeholder")
	}
	if _, err := renderRepoTemplate(tmpl, "owner/repo", "owner", "repo"); err != nil {
		return err
	}
	return nil
}

func renderRepoTemplate(tmpl, repo, owner, repoName string) (string, error) {
	if strings.TrimSpace(tmpl) == "" {
		return repo, nil
	}
	rendered, err := renderTemplateSinglePass(tmpl, map[string]string{
		"repo":       repo,
		"repo_owner": owner,
		"repo_name":  repoName,
	}, 256)
	if err != nil {
		return "", err
	}
	rendered = strings.TrimSpace(rendered)
	if rendered == "" || hasASCIIControlChars(rendered) || strings.Contains(rendered, "..") || strings.ContainsRune(rendered, '\\') || strings.HasPrefix(rendered, "-") || strings.Contains(rendered, "://") {
		return "", errors.New("rendered webhook repo target failed safety validation")
	}
	return rendered, nil
}

func validatePromptTemplate(tmpl string, event WebhookEventType, hasCmdPrefix bool) error {
	if strings.TrimSpace(tmpl) == "" {
		return errors.New("webhook rule prompt_template must not be empty")
	}
	if len(tmpl) > MaxWebhookTemplateBytes || strings.ContainsRune(tmpl, '\x00') || hasNonWhitespaceASCIIControlChars(tmpl) {
		return errors.New("webhook rule prompt_template exceeds limits or contains control characters")
	}
	allowed := map[string]bool{
		"event":              true,
		"action":             true,
		"repo":               true,
		"repo_owner":         true,
		"repo_name":          true,
		"sender":             true,
		"author_association": true,
		"delivery_id":        true,
		"number":             true,
		"title":              true,
		"body":               true,
		"profile":            true,
		"rule_id":            true,
	}
	if event == WebhookEventIssues || event == WebhookEventIssueComment {
		allowed["label"] = true
	}
	if hasCmdPrefix {
		allowed["command"] = true
		allowed["command_args"] = true
	}
	if event == WebhookEventPullRequestReviewComment {
		allowed["path"] = true
		allowed["commit_id"] = true
	}
	return validateTemplatePlaceholders(tmpl, allowed)
}

func validateTemplatePlaceholders(tmpl string, allowed map[string]bool) error {
	i := 0
	for i < len(tmpl) {
		if tmpl[i] == '}' && i+1 < len(tmpl) && tmpl[i+1] == '}' {
			return errors.New("unmatched closing template delimiter")
		}
		if tmpl[i] == '{' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			endRel := strings.Index(tmpl[i+2:], "}}")
			if endRel < 0 {
				return errors.New("unclosed template placeholder")
			}
			name := tmpl[i+2 : i+2+endRel]
			if name == "" || !allowed[name] {
				return errors.New("unknown or disallowed template placeholder")
			}
			i = i + 2 + endRel + 2
			continue
		}
		i++
	}
	return nil
}

func renderTemplateSinglePass(tmpl string, vars map[string]string, maxBytes int) (string, error) {
	var b strings.Builder
	b.Grow(min(len(tmpl)*2, maxBytes))
	i := 0
	for i < len(tmpl) {
		if tmpl[i] == '{' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			endRel := strings.Index(tmpl[i+2:], "}}")
			if endRel < 0 {
				return "", errors.New("unclosed template placeholder")
			}
			name := tmpl[i+2 : i+2+endRel]
			val, ok := vars[name]
			if !ok {
				return "", errors.New("unknown template placeholder")
			}
			if b.Len()+len(val) > maxBytes {
				return "", errors.New("rendered template exceeds maximum length")
			}
			b.WriteString(val)
			i = i + 2 + endRel + 2
			continue
		}
		if b.Len()+1 > maxBytes {
			return "", errors.New("rendered template exceeds maximum length")
		}
		b.WriteByte(tmpl[i])
		i++
	}
	return b.String(), nil
}

func hasNonTabASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func hasNonWhitespaceASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeSingleLineBounded(raw string, maxBytes int) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	prevSpace := true
	for i := 0; i < len(raw); {
		r, width := utf8.DecodeRuneInString(raw[i:])
		i += width
		if r == utf8.RuneError && width == 1 {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !prevSpace {
				if b.Len()+1 > maxBytes {
					break
				}
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+width > maxBytes {
			break
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}
