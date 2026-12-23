package scm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultGHCLITimeout     = 30 * time.Second
	maxGHCLIRespBytes       = 1 << 20
	maxCommitStatusDescLen  = 140
	maxCommitStatusCtxLen   = 128
	defaultCommitStatusCtx  = "oap/verify"
	maxFeedbackCommentBytes = 64 << 10
)

// CommentPoster posts host-side issue/PR comments without giving oap server Git/forge credentials.
type CommentPoster interface {
	Name() string
	Comment(ctx context.Context, req CommentRequest) error
}

// CommitStatusRequest posts a commit status check (pending|success|failure|error) on a commit SHA.
type CommitStatusRequest struct {
	Repo        string                   `json:"repo,omitempty"`
	Remote      string                   `json:"remote,omitempty"`
	CommitSHA   string                   `json:"commit_sha"`
	State       domain.CommitStatusState `json:"state"`
	Context     string                   `json:"context,omitempty"`
	Description string                   `json:"description,omitempty"`
	TargetURL   string                   `json:"target_url,omitempty"`
}

// StatusPoster is implemented by host-side SCM backends capable of posting PR commit statuses.
type StatusPoster interface {
	PostCommitStatus(ctx context.Context, req CommitStatusRequest) error
}

func validateCommitStatusRequest(req CommitStatusRequest, requireGitHubSlug bool, backstop *security.SecretBackstop) (CommitStatusRequest, string, string, error) {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	clean := req
	clean.Repo = strings.TrimSpace(req.Repo)
	clean.Remote = strings.TrimSpace(req.Remote)
	clean.CommitSHA = strings.TrimSpace(req.CommitSHA)
	clean.Context = strings.TrimSpace(req.Context)
	if clean.Context == "" {
		clean.Context = defaultCommitStatusCtx
	}
	clean.Description = strings.TrimSpace(req.Description)
	clean.TargetURL = strings.TrimSpace(req.TargetURL)

	var owner, repoName string
	if requireGitHubSlug {
		var err error
		owner, repoName, err = validateGitHubRepoSlug(clean.Repo)
		if err != nil {
			return CommitStatusRequest{}, "", "", err
		}
	} else if clean.Repo != "" && hasASCIIControl(clean.Repo) {
		return CommitStatusRequest{}, "", "", security.InvalidInputError("commit status repo contains control characters")
	}
	if !domain.IsFullGitCommitSHA(clean.CommitSHA) {
		return CommitStatusRequest{}, "", "", security.InvalidInputError("commit status commit_sha must be a 40-char or 64-char hex digest")
	}
	if !clean.State.Valid() {
		return CommitStatusRequest{}, "", "", security.InvalidInputError("commit status state must be pending, success, failure, or error")
	}
	if len(clean.Context) > maxCommitStatusCtxLen || hasASCIIControl(clean.Context) {
		return CommitStatusRequest{}, "", "", security.InvalidInputError("commit status context is invalid")
	}
	if utf8.RuneCountInString(clean.Description) > maxCommitStatusDescLen || hasASCIIControl(clean.Description) {
		return CommitStatusRequest{}, "", "", security.InvalidInputError("commit status description exceeds 140 chars or contains control characters")
	}
	if clean.TargetURL != "" {
		u, err := url.Parse(clean.TargetURL)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || hasASCIIControl(clean.TargetURL) {
			return CommitStatusRequest{}, "", "", security.InvalidInputError("commit status target_url must be a credential-free http(s) URL")
		}
	}
	for _, field := range []string{clean.Repo, clean.Remote, clean.CommitSHA, clean.Context, clean.Description, clean.TargetURL} {
		if err := backstop.Check([]byte(field)); err != nil {
			return CommitStatusRequest{}, "", "", err
		}
	}
	return clean, owner, repoName, nil
}

// GHCLICommenter posts PR/issue comments and commit statuses through the host `gh` CLI
// while passing comment text strictly via stdin (`--body-file -`) and scanning with SecretBackstop.
type GHCLICommenter struct {
	GHBin       string
	Host        string
	DefaultRepo string
	Token       string
	Timeout     time.Duration
	Backstop    *security.SecretBackstop
}

var (
	_ CommentPoster = (*GHCLICommenter)(nil)
	_ StatusPoster  = (*GHCLICommenter)(nil)
)

// Name returns "gh".
func (g *GHCLICommenter) Name() string {
	return "gh"
}

// Comment invokes `gh pr comment` (or `gh issue comment`) with `--body-file -` after fail-closed validation.
func (g *GHCLICommenter) Comment(ctx context.Context, req CommentRequest) error {
	repo := strings.TrimSpace(req.Repo)
	if repo == "" && g != nil {
		repo = strings.TrimSpace(g.DefaultRepo)
	}
	owner, repoName, err := validateGitHubRepoSlug(repo)
	if err != nil {
		return err
	}
	if req.PRNumber <= 0 {
		return security.InvalidInputError("pr_number must be positive for gh comments")
	}
	if strings.TrimSpace(req.Body) == "" {
		return security.InvalidInputError("comment body must not be empty")
	}
	if len(req.Body) > maxFeedbackCommentBytes || strings.ContainsRune(req.Body, '\x00') {
		return security.InvalidInputError("comment body exceeds size limit or contains NUL bytes")
	}
	targetKind := strings.ToLower(strings.TrimSpace(req.TargetKind))
	if targetKind == "" {
		targetKind = "pr"
	}
	if targetKind != "pr" && targetKind != "issue" {
		return security.InvalidInputError("comment target_kind must be pr or issue")
	}

	backstop := g.effectiveBackstop()
	if err := backstop.Check([]byte(req.Body)); err != nil {
		return err
	}

	slug := owner + "/" + repoName
	host, err := g.resolvedHost()
	if err != nil {
		return err
	}
	repoArg := slug
	if host != "" {
		repoArg = host + "/" + slug
	}
	args := []string{targetKind, "comment", strconv.Itoa(req.PRNumber), "--repo", repoArg, "--body-file", "-"}
	return g.runGH(ctx, host, args, []byte(req.Body))
}

// PostCommitStatus posts a GitHub commit status via `gh api repos/<owner>/<repo>/statuses/<sha> --method POST --input -`.
func (g *GHCLICommenter) PostCommitStatus(ctx context.Context, req CommitStatusRequest) error {
	if strings.TrimSpace(req.Repo) == "" && g != nil {
		req.Repo = g.DefaultRepo
	}
	clean, owner, repoName, err := validateCommitStatusRequest(req, true, g.effectiveBackstop())
	if err != nil {
		return err
	}
	host, err := g.resolvedHost()
	if err != nil {
		return err
	}
	payload := struct {
		State       string `json:"state"`
		Context     string `json:"context"`
		Description string `json:"description,omitempty"`
		TargetURL   string `json:"target_url,omitempty"`
	}{
		State:       string(clean.State),
		Context:     clean.Context,
		Description: clean.Description,
		TargetURL:   clean.TargetURL,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return security.InvalidInputError("cannot encode commit status payload")
	}
	if err := g.effectiveBackstop().Check(raw); err != nil {
		return err
	}
	endpoint := fmt.Sprintf("repos/%s/%s/statuses/%s", owner, repoName, clean.CommitSHA)
	args := []string{"api", endpoint, "--method", "POST", "--input", "-"}
	if host != "" {
		args = []string{"api", "--hostname", host, endpoint, "--method", "POST", "--input", "-"}
	}
	return g.runGH(ctx, host, args, raw)
}

// NormalizeGitHubHost extracts and validates a GitHub/GHES hostname from a bare host or API URL.
func NormalizeGitHubHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if hasASCIIControl(trimmed) || strings.HasPrefix(trimmed, "-") {
		return "", security.InvalidInputError("invalid github host")
	}
	var host string
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" || u.User != nil {
			return "", security.InvalidInputError("invalid github host or api url")
		}
		if u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
			return "", security.AuthDeniedError("github api url requires https outside loopback tests")
		}
		host = strings.ToLower(strings.TrimSpace(u.Host))
	} else {
		if strings.ContainsAny(trimmed, "/\\@? ") {
			return "", security.InvalidInputError("invalid github hostname")
		}
		host = strings.ToLower(trimmed)
	}
	if host == "api.github.com" {
		return "github.com", nil
	}
	if rest, ok := strings.CutPrefix(host, "api."); ok && strings.HasSuffix(rest, ".ghe.com") && len(rest) > len(".ghe.com") {
		return rest, nil
	}
	if host == "" || strings.HasPrefix(host, "-") || strings.Contains(host, "..") {
		return "", security.InvalidInputError("invalid github hostname")
	}
	return host, nil
}

// isGHESHost matches GitHub CLI's documented host classification:
// github.com, *.ghe.com, and github.localhost use GH_TOKEN; all other hosts use GH_ENTERPRISE_TOKEN.
func isGHESHost(rawHost string) bool {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || h == "github.com" || h == "github.localhost" {
		return false
	}
	if strings.HasSuffix(h, ".ghe.com") && len(h) > len(".ghe.com") {
		return false
	}
	return true
}

func (g *GHCLICommenter) resolvedHost() (string, error) {
	if g == nil || strings.TrimSpace(g.Host) == "" {
		return "", nil
	}
	return NormalizeGitHubHost(g.Host)
}

func (g *GHCLICommenter) runGH(ctx context.Context, host string, args []string, stdinBytes []byte) error {
	bin := "gh"
	if g != nil && strings.TrimSpace(g.GHBin) != "" {
		bin = strings.TrimSpace(g.GHBin)
	}
	if strings.HasPrefix(bin, "-") || hasASCIIControl(bin) {
		return security.InvalidInputError("invalid gh binary path")
	}
	timeout := defaultGHCLITimeout
	if g != nil && g.Timeout > 0 {
		timeout = g.Timeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...) //nolint:gosec // intentional host-side gh CLI invocation with validated args and stdin body (2026-12-23)
	configurePluginProcessGroup(cmd)
	defer killPluginProcessGroup(cmd)
	cmd.Env = g.buildEnv(host)
	cmd.Stdin = bytes.NewReader(stdinBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedBuffer{buf: &stdout, max: maxGHCLIRespBytes}
	cmd.Stderr = &boundedBuffer{buf: &stderr, max: 4 << 10}

	err := cmd.Run()
	killPluginProcessGroup(cmd)
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return security.UpstreamFailedError("gh cli command timed out")
		}
		return security.UpstreamFailedError("gh cli command failed")
	}
	return nil
}

func (g *GHCLICommenter) buildEnv(host string) []string {
	allow := []string{
		"PATH", "HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR", "GH_HOST",
		"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_TOKEN", "GITHUB_TOKEN", "GITHUB_HOST",
		"GH_PROMPT_DISABLED",
		"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
	}
	env := make([]string, 0, len(allow)+3)
	hasExplicitToken := g != nil && strings.TrimSpace(g.Token) != ""
	hasExplicitHost := host != ""
	effectiveHost := host
	if effectiveHost == "" {
		effectiveHost = strings.TrimSpace(os.Getenv("GH_HOST"))
	}
	isEnterpriseHost := isGHESHost(effectiveHost)
	for _, key := range allow {
		if hasExplicitHost && (key == "GH_HOST" || key == "GITHUB_HOST") {
			continue
		}
		if hasExplicitToken && (key == "GH_TOKEN" || key == "GITHUB_TOKEN" || key == "GH_ENTERPRISE_TOKEN" || key == "GITHUB_ENTERPRISE_TOKEN") {
			continue
		}
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	if hasExplicitHost {
		env = append(env, "GH_HOST="+host)
	}
	if hasExplicitToken {
		if isEnterpriseHost {
			env = append(env, "GH_ENTERPRISE_TOKEN="+strings.TrimSpace(g.Token))
		} else {
			env = append(env, "GH_TOKEN="+strings.TrimSpace(g.Token))
		}
	}
	return env
}

func (g *GHCLICommenter) effectiveBackstop() *security.SecretBackstop {
	if g != nil && g.Backstop != nil {
		return g.Backstop
	}
	return security.NewSecretBackstop()
}

// FeedbackRequest configures host-side PR/issue comment and/or commit status feedback.
type FeedbackRequest struct {
	Poster        CommentPoster
	RunID         string
	Repo          string
	Remote        string
	TargetKind    string
	PRNumber      int
	PRID          string
	Body          string
	Status        *CommitStatusRequest
	RedactSecrets bool
	DryRun        bool
	Backstop      *security.SecretBackstop
	AuditLog      *security.AuditLog
	Now           func() time.Time
}

// FeedbackResult summarizes validated, redacted, and optionally executed PR/issue feedback.
type FeedbackResult struct {
	Publisher     string               `json:"publisher"`
	Repo          string               `json:"repo,omitempty"`
	TargetKind    string               `json:"target_kind,omitempty"`
	PRNumber      int                  `json:"pr_number,omitempty"`
	PRID          string               `json:"pr_id,omitempty"`
	Body          string               `json:"body,omitempty"`
	Status        *CommitStatusRequest `json:"status,omitempty"`
	Redacted      bool                 `json:"redacted"`
	DryRun        bool                 `json:"dry_run"`
	CommentPosted bool                 `json:"comment_posted"`
	StatusPosted  bool                 `json:"status_posted"`
	Error         string               `json:"error,omitempty"`
}

// ExecuteFeedback validates, optionally redacts via SecretBackstop, enforces fail-closed secret checks,
// supports --dry-run previewing, and executes comment and/or commit status posting on the host side.
func ExecuteFeedback(ctx context.Context, req FeedbackRequest) (FeedbackResult, error) {
	if req.Poster == nil {
		return FeedbackResult{}, security.InvalidInputError("feedback requires a configured publisher or commenter")
	}
	backstop := req.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	nowFn := req.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	recordAudit := func(action, outcome, detail string) error {
		if req.AuditLog == nil || req.DryRun {
			return nil
		}
		return req.AuditLog.Append(domain.AuditEntry{
			Timestamp: nowFn().UTC(),
			RunID:     strings.TrimSpace(req.RunID),
			Actor:     "host",
			Action:    action,
			Resource:  strings.TrimSpace(req.Repo),
			Outcome:   outcome,
			Detail:    detail,
		})
	}
	failWithAudit := func(action, detail string, cause error) error {
		if aerr := recordAudit(action, "deny", detail); aerr != nil {
			return errors.Join(cause, aerr)
		}
		return cause
	}

	if lp, isLocal := req.Poster.(*GitLocalPublisher); isLocal && strings.TrimSpace(lp.RecordsDir) == "" {
		return FeedbackResult{}, security.InvalidInputError("git-local feedback requires a non-empty --records-dir")
	}
	if gh, isGH := req.Poster.(*GHCLICommenter); isGH {
		if _, err := gh.resolvedHost(); err != nil {
			return FeedbackResult{}, err
		}
	}
	if ghPub, isGitHub := req.Poster.(*GitHubPublisher); isGitHub {
		rawAPI := ""
		if ghPub != nil {
			rawAPI = ghPub.APIBaseURL
		}
		if _, err := ValidateGitHubAPIBaseURL(rawAPI); err != nil {
			return FeedbackResult{}, err
		}
	}

	hasComment := strings.TrimSpace(req.Body) != ""
	hasStatus := req.Status != nil
	if !hasComment && !hasStatus {
		return FeedbackResult{}, security.InvalidInputError("publish comment requires --body, --body-file, --run, or --status-state")
	}

	targetKind := strings.ToLower(strings.TrimSpace(req.TargetKind))
	if targetKind == "" {
		targetKind = "pr"
	}
	if targetKind != "pr" && targetKind != "issue" {
		return FeedbackResult{}, security.InvalidInputError("comment target_kind must be pr or issue")
	}

	cleanRepo := strings.TrimSpace(req.Repo)
	cleanRemote := strings.TrimSpace(req.Remote)
	cleanPRID := strings.TrimSpace(req.PRID)
	cleanRunID := strings.TrimSpace(req.RunID)
	if hasASCIIControl(cleanRepo) || hasASCIIControl(cleanPRID) || hasASCIIControl(cleanRunID) {
		return FeedbackResult{}, security.InvalidInputError("feedback metadata contains control characters")
	}
	if cleanRemote != "" {
		if err := validateRemoteTarget(cleanRemote); err != nil {
			return FeedbackResult{}, err
		}
	}
	if strings.Contains(cleanRepo, "://") {
		if err := validateRemoteTarget(cleanRepo); err != nil {
			return FeedbackResult{}, err
		}
	}
	for _, metaField := range []string{cleanRepo, cleanRemote, cleanPRID, cleanRunID} {
		if err := backstop.Check([]byte(metaField)); err != nil {
			return FeedbackResult{}, err
		}
	}

	res := FeedbackResult{
		Publisher: req.Poster.Name(),
		Repo:      cleanRepo,
		PRNumber:  req.PRNumber,
		PRID:      cleanPRID,
		DryRun:    req.DryRun,
	}
	if hasComment {
		res.TargetKind = targetKind
	}

	var cleanBody string
	if hasComment {
		if len(req.Body) > maxFeedbackCommentBytes || strings.ContainsRune(req.Body, '\x00') {
			return FeedbackResult{}, failWithAudit("scm.publish.comment", "invalid_body", security.InvalidInputError("comment body exceeds size limit or contains NUL bytes"))
		}
		if req.RedactSecrets {
			redactedBody, didRedact, rerr := backstop.Redact(req.Body)
			if rerr != nil {
				return FeedbackResult{}, failWithAudit("scm.publish.comment", "secret_detected", rerr)
			}
			cleanBody = redactedBody
			if didRedact {
				res.Redacted = true
			}
		} else {
			if err := backstop.Check([]byte(req.Body)); err != nil {
				return FeedbackResult{}, failWithAudit("scm.publish.comment", "secret_detected", err)
			}
			cleanBody = req.Body
		}
		if strings.TrimSpace(cleanBody) == "" {
			return FeedbackResult{}, security.InvalidInputError("comment body must not be empty")
		}
		// Validate target arguments even during --dry-run so dry-run catches bad slugs/IDs early.
		if res.Publisher == "gh" || res.Publisher == "github" {
			if _, _, err := validateGitHubRepoSlug(res.Repo); err != nil {
				return FeedbackResult{}, err
			}
			if res.PRNumber <= 0 {
				return FeedbackResult{}, security.InvalidInputError("comment requires positive --pr or --issue number")
			}
		} else {
			if res.Publisher == "git-local" && res.PRID != "" {
				if res.PRID == "." || res.PRID == ".." || strings.ContainsAny(res.PRID, "/\\") || hasASCIIControl(res.PRID) {
					return FeedbackResult{}, security.PathDeniedError("invalid pr_id for comment")
				}
				if res.PRNumber > 0 && res.PRID != fmt.Sprintf("local-pr-%d", res.PRNumber) && res.PRID != strconv.Itoa(res.PRNumber) {
					return FeedbackResult{}, security.InvalidInputError("conflicting pr_number and pr_id for git-local comment")
				}
			}
			if res.PRNumber <= 0 && res.PRID == "" {
				return FeedbackResult{}, security.InvalidInputError("comment requires positive --pr, --issue, or non-empty --pr-id")
			}
		}
		res.Body = cleanBody
	}

	var statusPoster StatusPoster
	var cleanStatus CommitStatusRequest
	if hasStatus {
		sp, ok := req.Poster.(StatusPoster)
		if !ok {
			return FeedbackResult{}, failWithAudit("scm.publish.status", "unsupported_publisher", security.InvalidInputError("selected publisher does not support commit status feedback"))
		}
		statusPoster = sp
		stReq := *req.Status
		if strings.TrimSpace(stReq.Repo) == "" {
			stReq.Repo = res.Repo
		}
		if strings.TrimSpace(stReq.Remote) == "" {
			stReq.Remote = cleanRemote
		}
		if req.RedactSecrets && stReq.Description != "" {
			redactedDesc, didRedact, rerr := backstop.Redact(stReq.Description)
			if rerr != nil {
				return FeedbackResult{}, failWithAudit("scm.publish.status", "secret_detected", rerr)
			}
			stReq.Description = redactedDesc
			if didRedact {
				res.Redacted = true
			}
		}
		requireSlug := res.Publisher == "gh" || res.Publisher == "github"
		validated, _, _, verr := validateCommitStatusRequest(stReq, requireSlug, backstop)
		if verr != nil {
			return FeedbackResult{}, failWithAudit("scm.publish.status", "invalid_status", verr)
		}
		cleanStatus = validated
		res.Status = &cleanStatus
	}

	if req.DryRun {
		return res, nil
	}

	if hasComment {
		if err := req.Poster.Comment(ctx, CommentRequest{
			Repo:       res.Repo,
			Remote:     cleanRemote,
			TargetKind: targetKind,
			PRNumber:   res.PRNumber,
			PRID:       res.PRID,
			Body:       cleanBody,
		}); err != nil {
			return res, failWithAudit("scm.publish.comment", res.Publisher, err)
		}
		res.CommentPosted = true
		if aerr := recordAudit("scm.publish.comment", "allow", res.Publisher); aerr != nil {
			return res, aerr
		}
	}

	if hasStatus {
		if err := statusPoster.PostCommitStatus(ctx, cleanStatus); err != nil {
			return res, failWithAudit("scm.publish.status", res.Publisher, err)
		}
		res.StatusPosted = true
		if aerr := recordAudit("scm.publish.status", "allow", res.Publisher); aerr != nil {
			return res, aerr
		}
	}

	return res, nil
}

// FormatRunFeedbackBody builds a deterministic Markdown status summary for a run and optional publication receipt.
// Host filesystem paths are never published; Repository is included only when a public owner/repo slug is available.
func FormatRunFeedbackBody(run domain.Run, pub *domain.Publication) string {
	var b strings.Builder
	b.WriteString("### OAP Run Feedback\n\n")
	_, _ = fmt.Fprintf(&b, "- **Run**: `%s`\n", run.ID)
	_, _ = fmt.Fprintf(&b, "- **Mode**: `%s`\n", run.Mode)
	_, _ = fmt.Fprintf(&b, "- **Status**: `%s`\n", run.Status)
	displayRepo := ""
	if pub != nil {
		if owner, name, err := domain.ParseGitHubRepoSlug(pub.Repo); err == nil {
			displayRepo = owner + "/" + name
		}
	}
	if displayRepo == "" {
		if owner, name, err := domain.ParseGitHubRepoSlug(run.Repo); err == nil {
			displayRepo = owner + "/" + name
		}
	}
	if displayRepo != "" {
		_, _ = fmt.Fprintf(&b, "- **Repository**: `%s`\n", displayRepo)
	}
	if run.Harness != "" {
		_, _ = fmt.Fprintf(&b, "- **Harness**: `%s`\n", run.Harness)
	}
	if pub != nil {
		if pub.HeadBranch != "" {
			_, _ = fmt.Fprintf(&b, "- **Branch**: `%s`\n", pub.HeadBranch)
		}
		if pub.CommitSHA != "" {
			_, _ = fmt.Fprintf(&b, "- **Commit**: `%s`\n", pub.CommitSHA)
		}
		if pub.PRURL != "" {
			_, _ = fmt.Fprintf(&b, "- **PR**: %s\n", pub.PRURL)
		}
		_, _ = fmt.Fprintf(&b, "- **Verified**: `%t`\n", pub.Verified)
	}
	if summary := strings.TrimSpace(run.Summary); summary != "" {
		_, _ = fmt.Fprintf(&b, "\n**Summary**: %s\n", summary)
	}
	return b.String()
}
