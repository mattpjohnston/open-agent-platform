package scm

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const defaultVerifyTimeout = 5 * time.Minute

// PublishPipeline executes host-side split-credential verification and publishing:
// SecretBackstop -> diff path scope -> chore PacingBudget/publish_window -> clean host mirror ->
// stripped-env repo verify -> host-credential push & draft PR -> outbound tracking & audit.
type PublishPipeline struct {
	Store     store.Store
	Publisher Publisher
	Backstop  *security.SecretBackstop
	AuditLog  *security.AuditLog
	Now       func() time.Time
}

// PublishRequest provides target run, repository, governance, and PR options.
type PublishRequest struct {
	RunID               string
	Repo                string
	Remote              string
	Branch              string
	BaseBranch          string
	Title               string
	Body                string
	Draft               bool
	Mode                domain.RunMode
	RepoConfig          domain.RepoConfig
	VerifyCommand       string
	VerifyTimeout       time.Duration
	AllowedPaths        []string
	DeniedPaths         []string
	PacingBudget        *domain.PacingBudget
	PublishWindow       *domain.PublishWindow
	Assignee            string
	Channel             string
	RequireApprovedGate bool
	GateKind            domain.GateKind
	GateReason          string
}

// PublishResult summarizes verified files, pushed branch, PR metadata, and governance status.
type PublishResult struct {
	RunID     string         `json:"run_id"`
	Mode      domain.RunMode `json:"mode"`
	Publisher string         `json:"publisher"`
	Files     []string       `json:"files"`
	Branch    string         `json:"branch"`
	CommitSHA string         `json:"commit_sha"`
	PR        PRResult       `json:"pr"`
	Verified  bool           `json:"verified"`
}

// Execute runs the full split-credential publish pipeline fail-closed.
func (p *PublishPipeline) Execute(ctx context.Context, req PublishRequest) (PublishResult, error) {
	if p == nil || p.Store == nil || p.Publisher == nil {
		return PublishResult{}, security.InvalidInputError("publish pipeline requires store and publisher")
	}
	if _, err := domain.NewRunID(req.RunID); err != nil {
		return PublishResult{}, security.InvalidInputError("invalid run id for publish")
	}

	backstop := p.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	nowFn := p.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	run, found, err := p.Store.GetRun(ctx, req.RunID)
	if err != nil {
		return PublishResult{}, err
	}
	if !found {
		return PublishResult{}, security.InvalidInputError("run not found")
	}
	if run.Status != domain.RunStatusSucceeded {
		return PublishResult{}, security.GateBlockedError("only succeeded runs may be published")
	}

	mode := req.Mode
	if mode == "" {
		mode = run.Mode
	}
	if !mode.Valid() {
		return PublishResult{}, security.InvalidInputError("invalid run mode for publish")
	}

	patch, hasDiff, err := p.Store.GetDiff(ctx, req.RunID)
	if err != nil {
		return PublishResult{}, err
	}
	if !hasDiff || len(bytes.TrimSpace(patch)) == 0 {
		return PublishResult{}, security.InvalidInputError("run has no verified diff to publish")
	}

	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "oap/" + run.ID
	}
	if err := validateRefName(branch); err != nil {
		return PublishResult{}, err
	}
	if req.BaseBranch != "" {
		if err := validateRefName(req.BaseBranch); err != nil {
			return PublishResult{}, err
		}
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "oap: changes from " + run.ID
	}
	effectiveRepo := strings.TrimSpace(req.Repo)
	if effectiveRepo == "" {
		effectiveRepo = run.Repo
	}
	effectiveChannel := strings.TrimSpace(req.Channel)
	if effectiveChannel == "" {
		effectiveChannel = p.Publisher.Name()
	}

	// Validate remote target and scan patch plus all metadata before mirror, verify, or remote ops.
	if req.Remote != "" {
		if err := validateRemoteTarget(req.Remote); err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
	}
	for _, raw := range [][]byte{
		patch,
		[]byte(title),
		[]byte(req.Body),
		[]byte(branch),
		[]byte(req.BaseBranch),
		[]byte(req.Remote),
		[]byte(effectiveRepo),
		[]byte(req.Assignee),
		[]byte(effectiveChannel),
	} {
		if err := backstop.Check(raw); err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
	}

	allowed := req.AllowedPaths
	if len(allowed) == 0 {
		allowed = req.RepoConfig.AllowedPaths
	}
	denied := req.DeniedPaths
	if len(denied) == 0 {
		denied = req.RepoConfig.DeniedPaths
	}
	scopeRep, err := gate.EvaluateDiffScope(patch, allowed, denied)
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, err
	}

	budget := req.PacingBudget
	if budget == nil {
		budget = req.RepoConfig.PacingBudget
	}

	// Enforce Chore Mode governance (publish_window, PacingBudget, optional gate approval).
	// Craft Mode retains zero caps on window/pacing per platform invariant.
	if mode == domain.RunModeChore {
		win := req.PublishWindow
		if win == nil {
			win = req.RepoConfig.PublishWindow
		}
		if win != nil {
			winDec, werr := gate.EvaluatePublishWindow(*win, now)
			if werr != nil {
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, werr
			}
			if !winDec.Allowed {
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("chore publish blocked outside publish_window")
			}
		}
		if budget != nil {
			if _, perr := gate.CheckPacing(ctx, p.Store, *budget, req.Assignee, effectiveChannel, now); perr != nil {
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, perr
			}
		}
	}

	if req.RequireApprovedGate || req.GateKind != "" {
		if req.GateKind != "" && !req.GateKind.Valid() {
			return PublishResult{}, security.InvalidInputError("invalid publish gate_kind")
		}
		approved, gerr := p.hasApprovedGate(ctx, run.ID, req.GateKind)
		if gerr != nil {
			return PublishResult{}, gerr
		}
		if !approved {
			if req.GateKind != "" {
				q := gate.NewQueue(p.Store, backstop, func() time.Time { return now })
				if _, qerr := p.enqueuePublishGate(ctx, q, req, run.ID, mode, effectiveChannel, budget); qerr != nil {
					return PublishResult{}, qerr
				}
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("run lacks an approved governance gate")
		}
	}

	// Fetch clean host mirror without exposing container state.
	mirror, err := p.Publisher.FetchMirror(ctx, FetchMirrorRequest{
		Repo:    effectiveRepo,
		Remote:  req.Remote,
		BaseRef: req.BaseBranch,
	})
	if err != nil {
		return PublishResult{}, err
	}
	defer func() { _ = mirror.Cleanup() }()

	if linfo, lerr := os.Lstat(mirror.Dir); lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return PublishResult{}, security.SymlinkBlockedError("workspace_root_symlink")
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(mirror.Dir); err != nil {
		return PublishResult{}, err
	}
	if err := sandbox.VerifyCleanWorkspaceTree(mirror.Dir); err != nil {
		return PublishResult{}, err
	}

	// Enforce trusted base-branch .oap.yaml governance if not already supplied by caller
	// before applying any untrusted patch onto the mirror.
	baseCfg, foundBaseCfg, cfgErr := sandbox.LoadRepoConfig(mirror.Dir, backstop)
	if cfgErr != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, cfgErr
	}
	verifyCmd := strings.TrimSpace(req.VerifyCommand)
	if verifyCmd == "" {
		verifyCmd = strings.TrimSpace(req.RepoConfig.Verify)
	}
	if foundBaseCfg {
		addedScope := false
		if len(allowed) == 0 && len(baseCfg.AllowedPaths) > 0 {
			allowed = baseCfg.AllowedPaths
			addedScope = true
		}
		if len(denied) == 0 && len(baseCfg.DeniedPaths) > 0 {
			denied = baseCfg.DeniedPaths
			addedScope = true
		}
		if addedScope {
			scopeRep, err = gate.EvaluateDiffScope(patch, allowed, denied)
			if err != nil {
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, err
			}
		}
		if mode == domain.RunModeChore {
			if req.PublishWindow == nil && req.RepoConfig.PublishWindow == nil && baseCfg.PublishWindow != nil {
				winDec, werr := gate.EvaluatePublishWindow(*baseCfg.PublishWindow, now)
				if werr != nil {
					p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
					return PublishResult{}, werr
				}
				if !winDec.Allowed {
					p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
					return PublishResult{}, security.GateBlockedError("chore publish blocked outside publish_window")
				}
			}
			if budget == nil && baseCfg.PacingBudget != nil {
				budget = baseCfg.PacingBudget
				if _, perr := gate.CheckPacing(ctx, p.Store, *budget, req.Assignee, effectiveChannel, now); perr != nil {
					p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
					return PublishResult{}, perr
				}
			}
		}
		if verifyCmd == "" {
			verifyCmd = strings.TrimSpace(baseCfg.Verify)
		}
	}

	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = mirror.BaseBranch
	}
	if baseBranch == "" {
		baseBranch = "main"
	}

	// Checkout feature branch, apply diff, verify tree, and commit cleanly BEFORE exporting
	// a detached .git-free snapshot for repo verify.
	if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "checkout", "-q", "-B", branch); err != nil {
		return PublishResult{}, security.UpstreamFailedError("cannot prepare target branch in mirror")
	}
	if err := applyPatchClean(ctx, mirror.Dir, patch); err != nil {
		return PublishResult{}, err
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(mirror.Dir); err != nil {
		return PublishResult{}, err
	}
	if err := sandbox.VerifyCleanWorkspaceTree(mirror.Dir); err != nil {
		return PublishResult{}, err
	}
	if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "add", "-A"); err != nil {
		return PublishResult{}, security.UpstreamFailedError("cannot stage patched files in mirror")
	}
	if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil,
		"-c", "user.name=oap", "-c", "user.email=oap@local",
		"commit", "-q", "--no-verify", "-m", title,
	); err != nil {
		return PublishResult{}, security.UpstreamFailedError("cannot commit patched changes in mirror")
	}
	expectedSHA, err := headCommitSHA(ctx, mirror.Dir)
	if err != nil {
		return PublishResult{}, err
	}

	verified := false
	if verifyCmd != "" {
		if err := backstop.Check([]byte(verifyCmd)); err != nil {
			return PublishResult{}, err
		}
		archiveBytes, aerr := runIsolatedGitCmd(ctx, mirror.Dir, nil, "archive", "--format=tar", "HEAD")
		if aerr != nil {
			return PublishResult{}, security.UpstreamFailedError("cannot export committed tree for verify")
		}
		verifyDir, merr := os.MkdirTemp("", "oap-verify-tree-")
		if merr != nil {
			return PublishResult{}, security.InvalidInputError("cannot create isolated verify tree")
		}
		defer func() { _ = os.RemoveAll(verifyDir) }()
		if err := sandbox.ExtractTarArchiveSafe(archiveBytes, verifyDir); err != nil {
			return PublishResult{}, err
		}
		if err := security.VerifyWorkspaceNoSymlinkEscape(verifyDir); err != nil {
			return PublishResult{}, err
		}
		if err := sandbox.VerifyCleanWorkspaceTree(verifyDir); err != nil {
			return PublishResult{}, err
		}
		if err := runIsolatedRepoVerify(ctx, verifyDir, verifyCmd, req.VerifyTimeout, backstop); err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
		verified = true
	}

	postVerifySHA, err := headCommitSHA(ctx, mirror.Dir)
	if err != nil {
		return PublishResult{}, err
	}
	if postVerifySHA != expectedSHA {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("mirror HEAD commit changed unexpectedly during verify")
	}

	pushRemote := strings.TrimSpace(req.Remote)
	if pushRemote == "" {
		pushRemote = mirror.Remote
	}
	pushRes, err := p.Publisher.PushBranch(ctx, PushBranchRequest{
		WorkDir:       mirror.Dir,
		Remote:        pushRemote,
		Branch:        branch,
		BaseBranch:    baseBranch,
		CommitMessage: title,
	})
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "error", p.Publisher.Name())
		return PublishResult{}, err
	}
	if pushRes.CommitSHA != "" && pushRes.CommitSHA != expectedSHA {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("pushed commit SHA does not match verified commit")
	}

	prRes, err := p.Publisher.OpenPR(ctx, OpenPRRequest{
		Repo:       effectiveRepo,
		Remote:     pushRemote,
		HeadBranch: branch,
		BaseBranch: baseBranch,
		Title:      title,
		Body:       req.Body,
		Draft:      req.Draft,
	})
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "error", p.Publisher.Name())
		return PublishResult{}, err
	}

	if err := p.Store.RecordOutboundEvent(ctx, effectiveChannel, "publish", run.ID, now); err != nil {
		return PublishResult{}, err
	}
	p.recordAudit(now, run.ID, effectiveRepo, branch, "allow", p.Publisher.Name())

	return PublishResult{
		RunID:     run.ID,
		Mode:      mode,
		Publisher: p.Publisher.Name(),
		Files:     scopeRep.Files,
		Branch:    pushRes.Branch,
		CommitSHA: pushRes.CommitSHA,
		PR:        prRes,
		Verified:  verified,
	}, nil
}

func (p *PublishPipeline) hasApprovedGate(ctx context.Context, runID string, gateKind domain.GateKind) (bool, error) {
	gates, err := p.Store.ListGates(ctx, store.GateFilter{
		RunID:    runID,
		Kind:     gateKind,
		Decision: domain.GateDecisionApproved,
		Limit:    1,
	})
	if err != nil {
		return false, err
	}
	return len(gates) > 0, nil
}

func (p *PublishPipeline) enqueuePublishGate(
	ctx context.Context,
	q *gate.Queue,
	req PublishRequest,
	runID string,
	mode domain.RunMode,
	channel string,
	budget *domain.PacingBudget,
) (domain.Gate, error) {
	existing, err := q.List(ctx, store.GateFilter{
		RunID:    runID,
		Kind:     req.GateKind,
		Decision: domain.GateDecisionPending,
		Limit:    1,
	})
	if err != nil {
		return domain.Gate{}, err
	}
	if len(existing) > 0 {
		return existing[0], nil
	}
	reason := strings.TrimSpace(req.GateReason)
	if reason == "" {
		reason = "governance approval required before publish"
	}
	return q.Enqueue(ctx, gate.EnqueueRequest{
		RunID:        runID,
		Kind:         req.GateKind,
		Assignee:     req.Assignee,
		Channel:      channel,
		Reason:       reason,
		Mode:         mode,
		PacingBudget: budget,
	})
}

func (p *PublishPipeline) recordAudit(ts time.Time, runID, repo, branch, outcome, publisher string) {
	if p.AuditLog == nil {
		return
	}
	backstop := p.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	safeRepo := repo
	if safeRepo != "" && backstop.Check([]byte(safeRepo)) != nil {
		safeRepo = "[REDACTED]"
	}
	safeBranch := branch
	if safeBranch != "" && backstop.Check([]byte(safeBranch)) != nil {
		safeBranch = "[REDACTED]"
	}
	_ = p.AuditLog.Append(domain.AuditEntry{
		Timestamp: ts,
		RunID:     runID,
		Actor:     "oap.publish",
		Action:    "publish",
		Resource:  safeRepo,
		Outcome:   outcome,
		Provider:  publisher,
		Path:      safeBranch,
	})
}

func applyPatchClean(ctx context.Context, dir string, patch []byte) error {
	args := []string{"-c", "core.fsmonitor=false", "apply", "--whitespace=nowarn", "-"}
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // applies verified patch cleanly inside host mirror (2026-12-11)
	cmd.Dir = dir
	cmd.Env = isolatedGitEnv(nil)
	cmd.Stdin = bytes.NewReader(patch)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return security.UpstreamFailedError("failed to apply verified diff onto mirror")
	}
	return nil
}

func runIsolatedRepoVerify(ctx context.Context, workDir, verifyCmd string, timeout time.Duration, backstop *security.SecretBackstop) error {
	if timeout <= 0 {
		timeout = defaultVerifyTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	isoHome, err := os.MkdirTemp("", "oap-verify-home-")
	if err != nil {
		return security.InvalidInputError("cannot create isolated verify home")
	}
	defer func() { _ = os.RemoveAll(isoHome) }()

	cmd := exec.CommandContext(runCtx, "sh", "-c", verifyCmd) //nolint:gosec // intentional repository-configured verify command inside isolated host mirror (2026-12-11)
	configurePluginProcessGroup(cmd)
	cmd.Dir = workDir
	// Strip host credentials completely from repository verify environment.
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + isoHome,
		"TMPDIR=" + isoHome,
		"CI=true",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedBuffer{buf: &stdout, max: 1 << 20}
	cmd.Stderr = &boundedBuffer{buf: &stderr, max: 1 << 20}

	runErr := cmd.Run()
	if err := backstop.Check(stdout.Bytes()); err != nil {
		return err
	}
	if err := backstop.Check(stderr.Bytes()); err != nil {
		return err
	}
	if runErr != nil {
		return security.VerifyFailedError("repository verify command failed before publish")
	}
	return nil
}
