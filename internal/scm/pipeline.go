package scm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// PublishPipeline executes host-side split-credential verification and publishing:
// authoritative run mode -> SecretBackstop -> monotonic base-branch .oap.yaml policy ->
// chore PacingBudget/publish_window -> clean host mirror -> credential-free offline
// sandboxed repo verify -> host-credential push & draft PR -> outbound tracking & audit.
type PublishPipeline struct {
	Store     store.Store
	Publisher Publisher
	Verifier  sandbox.Runner
	Backstop  *security.SecretBackstop
	AuditLog  *security.AuditLog
	Now       func() time.Time
}

// PublishRequest provides target run, repository, governance, and PR options.
type PublishRequest struct {
	RunID                 string
	SessionID             string
	DisableSessionTrailer bool
	ResumePublicationID   string
	Repo                  string
	Remote                string
	Branch                string
	BaseBranch            string
	Title                 string
	Body                  string
	Draft                 bool
	Mode                  domain.RunMode
	RepoConfig            domain.RepoConfig
	VerifyCommand         string
	VerifyCommands        []string
	VerifyRunner          string
	VerifyRunnerCmd       []string
	VerifyTimeout         time.Duration
	ResourceCeilings      domain.SandboxResourceCaps
	AllowedPaths          []string
	DeniedPaths           []string
	PacingBudget          *domain.PacingBudget
	PublishWindow         *domain.PublishWindow
	Assignee              string
	Channel               string
	RequireApprovedGate   bool
	GateKind              domain.GateKind
	GateReason            string
}

const publicationLockTTL = 5 * time.Minute

// PublishResult summarizes verified files, pushed branch, PR metadata, and governance status.
type PublishResult struct {
	PublicationID   string                  `json:"publication_id,omitempty"`
	State           domain.PublicationState `json:"state,omitempty"`
	ImportedReceipt bool                    `json:"imported_receipt,omitempty"`
	RunID           string                  `json:"run_id"`
	Mode            domain.RunMode          `json:"mode"`
	Publisher       string                  `json:"publisher"`
	BaseCommit      string                  `json:"base_commit,omitempty"`
	IntentDigest    string                  `json:"intent_digest,omitempty"`
	Files           []string                `json:"files"`
	Branch          string                  `json:"branch"`
	CommitSHA       string                  `json:"commit_sha"`
	PR              PRResult                `json:"pr"`
	Verified        bool                    `json:"verified"`
	VerifyEvidence  domain.VerifyEvidence   `json:"verify_evidence,omitempty"`
	BlockedGateID   string                  `json:"blocked_gate_id,omitempty"`
}

// Execute runs the full split-credential publish pipeline fail-closed.
func (p *PublishPipeline) Execute(ctx context.Context, req PublishRequest) (result PublishResult, err error) {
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

	// Persisted run.Mode is authoritative: callers may assert the expected mode
	// via req.Mode, but may never downgrade a chore run to craft (or vice versa).
	mode := run.Mode
	if !mode.Valid() {
		return PublishResult{}, security.InvalidInputError("invalid run mode for publish")
	}
	if req.Mode != "" {
		if !req.Mode.Valid() {
			return PublishResult{}, security.InvalidInputError("invalid run mode for publish")
		}
		if req.Mode != run.Mode {
			p.recordAudit(now, run.ID, run.Repo, strings.TrimSpace(req.Branch), "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("publish mode must match persisted run mode")
		}
	}

	apiBaseURL, recordsDir, pubDefaultRepo := describePublisherTarget(p.Publisher)

	var (
		resumePub    domain.Publication
		hasResumePub bool
	)
	// Allow validated completed publication receipts to be retrieved idempotently via
	// ResumePublicationID even after retention pruning has cleaned up the run's stored diff.
	if resumeID := strings.TrimSpace(req.ResumePublicationID); resumeID != "" {
		rp, found, rerr := p.Store.GetPublicationByID(ctx, resumeID)
		if rerr != nil {
			return PublishResult{}, rerr
		}
		if !found {
			return PublishResult{}, security.InvalidInputError("publication not found for resume")
		}
		if rp.RunID != run.ID {
			return PublishResult{}, security.InvalidInputError("publication run_id does not match requested run")
		}
		if !recordsDirMatchesForResume(rp, recordsDir) {
			p.recordAudit(now, run.ID, run.Repo, strings.TrimSpace(req.Branch), "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("resume records_dir does not match recorded publication")
		}
		if rp.State == domain.PublicationStatePublished {
			if rp.ReservationID != "" {
				_ = p.Store.FinalizePublishReservation(ctx, rp.ReservationID, true, now)
			}
			var files []string
			if localPatch, hasLocal, derr := p.Store.GetDiff(ctx, run.ID); derr == nil && hasLocal && len(bytes.TrimSpace(localPatch)) > 0 {
				localSum := sha256.Sum256(localPatch)
				if hex.EncodeToString(localSum[:]) == rp.PatchSHA256 {
					if rep, serr := gate.EvaluateDiffScope(localPatch, nil, nil); serr == nil {
						files = rep.Files
					}
				}
			}
			return publicationToResult(rp, files), nil
		}
		resumePub = rp
		hasResumePub = true
	}

	patch, hasDiff, err := p.Store.GetDiff(ctx, req.RunID)
	if err != nil {
		return PublishResult{}, err
	}
	if !hasDiff || len(bytes.TrimSpace(patch)) == 0 {
		return PublishResult{}, security.InvalidInputError("run has no verified diff to publish")
	}
	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])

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
	trailerDisabled := IsSessionTrailerDisabled(req.DisableSessionTrailer, os.Getenv)
	trailerSessionID := strings.TrimSpace(req.SessionID)
	if trailerSessionID != "" {
		if _, err := domain.NewCraftSessionID(trailerSessionID); err != nil {
			return PublishResult{}, security.InvalidInputError("invalid publish session_id")
		}
	} else {
		trailerSessionID = run.ID
	}
	commitMessage := FormatCommitMessageWithSessionTrailer(
		title,
		trailerSessionID,
		trailerDisabled,
	)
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
		[]byte(trailerSessionID),
		[]byte(commitMessage),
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

	// Fast-fail caller scope & Chore governance checks before cloning a mirror.
	callerDenied := domain.MergeDeniedPaths(req.RepoConfig.DeniedPaths, req.DeniedPaths)
	scopeRep, err := evaluateMonotonicScope(patch, callerDenied, req.RepoConfig.AllowedPaths, req.AllowedPaths)
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, err
	}

	budget := domain.TightenPacingBudget(req.RepoConfig.PacingBudget, req.PacingBudget)

	// Enforce Chore Mode publish_window fast-fail before cloning a mirror.
	// PacingBudget admission is enforced atomically after checking whether an existing
	// durable Publication for this exact intent already holds a reservation or receipt.
	// Craft Mode retains zero caps on window/pacing per platform invariant.
	if mode == domain.RunModeChore {
		if werr := evaluatePublishWindows(nowFn().UTC(), req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, werr
		}
	}

	if req.GateKind != "" && !req.GateKind.Valid() {
		return PublishResult{}, security.InvalidInputError("invalid publish gate_kind")
	}

	// Reject explicit unsafe verify-runner requests before touching remote/gates.
	if strings.TrimSpace(req.VerifyRunner) != "" {
		if _, rerr := resolveVerifyRunner(mode, domain.RepoConfig{}, req, p.Verifier); rerr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, rerr
		}
	}

	if hasResumePub && resumePub.PatchSHA256 != patchSHA {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("run diff changed since publication was recorded")
	}

	// Fetch clean host mirror BEFORE queueing gates so remote repositories with
	// base-branch .oap.yaml still enforce allowed_paths, denied_paths,
	// publish_window, and PacingBudget before mutating gate state.
	mirror, err := p.Publisher.FetchMirror(ctx, FetchMirrorRequest{
		Repo:    effectiveRepo,
		Remote:  req.Remote,
		BaseRef: req.BaseBranch,
	})
	if err != nil {
		return PublishResult{}, err
	}
	defer func() { _ = mirror.Cleanup() }()

	mirror.Dir = filepath.Clean(mirror.Dir)
	if linfo, lerr := os.Lstat(mirror.Dir); lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return PublishResult{}, security.SymlinkBlockedError("workspace_root_symlink")
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(mirror.Dir); err != nil {
		return PublishResult{}, err
	}
	if err := sandbox.VerifyCleanWorkspaceTree(mirror.Dir); err != nil {
		return PublishResult{}, err
	}

	wantBaseBranch := strings.TrimSpace(req.BaseBranch)
	if wantBaseBranch == "" {
		wantBaseBranch = strings.TrimSpace(mirror.BaseBranch)
	}
	if wantBaseBranch != "" {
		symOut, serr := runIsolatedGitCmd(ctx, mirror.Dir, nil, "symbolic-ref", "-q", "HEAD")
		if serr != nil || strings.TrimSpace(string(symOut)) != "refs/heads/"+wantBaseBranch {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("base ref is not a branch")
		}
	}

	trustedBaseTip, err := headCommitSHA(ctx, mirror.Dir)
	if err != nil {
		return PublishResult{}, err
	}
	if hasResumePub {
		if err := validateCommitSHA(resumePub.BaseCommit); err != nil {
			return PublishResult{}, security.InvalidInputError("recorded publication base_commit is invalid")
		}
		if _, aerr := runIsolatedGitCmd(ctx, mirror.Dir, nil, "merge-base", "--is-ancestor", resumePub.BaseCommit, trustedBaseTip); aerr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("recorded publication base_commit is not an ancestor of trusted base branch")
		}
	}

	// Always load trusted base-branch .oap.yaml from the unpatched base-branch tip
	// before detaching to any historical resume commit so neither an older revision
	// nor a post-adoption retry can weaken current base-branch policy or verify config.
	baseCfg, foundBaseCfg, cfgErr := sandbox.LoadRepoConfig(mirror.Dir, backstop)
	if cfgErr != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, cfgErr
	}

	if hasResumePub {
		if _, cerr := runIsolatedGitCmd(ctx, mirror.Dir, nil, "checkout", "-q", "--detach", resumePub.BaseCommit); cerr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("recorded publication base_commit is no longer reachable in mirror")
		}
		if err := security.VerifyWorkspaceNoSymlinkEscape(mirror.Dir); err != nil {
			return PublishResult{}, err
		}
		if err := sandbox.VerifyCleanWorkspaceTree(mirror.Dir); err != nil {
			return PublishResult{}, err
		}
	}

	baseCommit, err := headCommitSHA(ctx, mirror.Dir)
	if err != nil {
		return PublishResult{}, err
	}
	if hasResumePub && baseCommit != resumePub.BaseCommit {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("mirror base_commit does not match recorded publication")
	}
	if foundBaseCfg {
		effectiveDenied := domain.MergeDeniedPaths(baseCfg.DeniedPaths, req.RepoConfig.DeniedPaths, req.DeniedPaths)
		scopeRep, err = evaluateMonotonicScope(patch, effectiveDenied, baseCfg.AllowedPaths, req.RepoConfig.AllowedPaths, req.AllowedPaths)
		if err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
		if mode == domain.RunModeChore {
			budget = domain.TightenPacingBudget(baseCfg.PacingBudget, budget)
		}
	}
	if mode == domain.RunModeChore {
		if werr := evaluatePublishWindows(nowFn().UTC(), baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
			p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, werr
		}
	}

	// Verify commands are strictly additive: base-branch .oap.yaml verify always runs first.
	allVerifyInputs := make([]string, 0, 3+len(req.VerifyCommands))
	allVerifyInputs = append(allVerifyInputs, baseCfg.Verify, req.RepoConfig.Verify, req.VerifyCommand)
	allVerifyInputs = append(allVerifyInputs, req.VerifyCommands...)
	verifyCmds := domain.ComposeVerifyCommands(allVerifyInputs...)
	for _, cmdStr := range verifyCmds {
		if err := backstop.Check([]byte(cmdStr)); err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
	}

	// Phase-1 prepare configuration (Dockerfile, Setup, and base Image when declared) comes
	// from trusted base-branch .oap.yaml (falling back to req.RepoConfig.Image only when the
	// base defines neither Image nor Dockerfile), while sandbox resource caps are monotonically
	// tightened across trusted base and local .oap.yaml.
	baseCaps, err := baseCfg.ResourceCaps()
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.InvalidInputError("invalid base repo sandbox resource caps")
	}
	localCaps, err := req.RepoConfig.ResourceCaps()
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.InvalidInputError("invalid local repo sandbox resource caps")
	}
	composedRepoCaps, err := domain.TightenSandboxResourceCaps(baseCaps, localCaps)
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.InvalidInputError("invalid repo sandbox resource caps")
	}
	verifyPrepCfg := domain.RepoConfig{
		Image:      strings.TrimSpace(baseCfg.Image),
		Dockerfile: strings.TrimSpace(baseCfg.Dockerfile),
		Setup:      append([]string(nil), baseCfg.Setup...),
		MemoryMB:   composedRepoCaps.MemoryMB,
		CPUs:       composedRepoCaps.CPUs,
	}
	if composedRepoCaps.VerifyTimeout > 0 {
		verifyPrepCfg.VerifyTimeout = composedRepoCaps.VerifyTimeout.String()
	}
	if verifyPrepCfg.Image == "" && verifyPrepCfg.Dockerfile == "" && strings.TrimSpace(req.RepoConfig.Image) != "" {
		verifyPrepCfg.Image = strings.TrimSpace(req.RepoConfig.Image)
	}

	var verifyRunner sandbox.Runner
	if len(verifyCmds) > 0 {
		verifyRunner, err = resolveVerifyRunner(mode, verifyPrepCfg, req, p.Verifier)
		if err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
	}

	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = mirror.BaseBranch
	}
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := validateRefName(baseBranch); err != nil {
		return PublishResult{}, err
	}
	if branch == baseBranch {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.InvalidInputError("head branch must not equal base branch")
	}

	pushRemote := strings.TrimSpace(req.Remote)
	if pushRemote == "" {
		pushRemote = mirror.Remote
	}
	prRepo := effectiveRepo
	if prRepo == "" {
		prRepo = pubDefaultRepo
	}
	canonicalTarget := canonicalPublishTarget(prRepo, pushRemote, apiBaseURL)

	effectiveDenied := domain.MergeDeniedPaths(baseCfg.DeniedPaths, req.RepoConfig.DeniedPaths, req.DeniedPaths)
	legacyPolicyCanonical := domain.CanonicalPublishPolicyString(
		mode,
		[][]string{baseCfg.AllowedPaths, req.RepoConfig.AllowedPaths, req.AllowedPaths},
		effectiveDenied,
		verifyCmds,
		[]*domain.PublishWindow{baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow},
		budget,
	)
	legacyPolicySum := sha256.Sum256([]byte(legacyPolicyCanonical))
	legacyPolicyDigest := hex.EncodeToString(legacyPolicySum[:])

	policyCanonical := legacyPolicyCanonical
	verifyBindingStable := true
	if len(verifyCmds) > 0 {
		if req.VerifyTimeout < 0 {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.InvalidInputError("publish verify_timeout must be non-negative")
		}
		effectiveVerifyCaps, cerr := resolvePublishVerifyCaps(verifyRunner, verifyPrepCfg, req.ResourceCeilings, req.VerifyTimeout)
		if cerr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, cerr
		}
		// Bind effective verification preparation config, resolved runner identity, and
		// effective resource caps into the policy digest so resumed publications cannot
		// reuse stale Verified state across environment, runner, or cap changes.
		var bindSuffix string
		bindSuffix, verifyBindingStable = verifyRunnerPolicyBinding(verifyRunner, verifyPrepCfg, effectiveVerifyCaps)
		policyCanonical += bindSuffix
	}
	// Bind non-default OAP-Session-ID trailer policy (explicit opt-out or custom
	// SessionID != run.ID) into policyCanonical so toggling OAP_DISABLE_SESSION_TRAILER
	// or changing SessionID invalidates gate approvals and blocks mismatched --resume.
	// Default M11.1 publishes (trailer enabled with run.ID) are a pure deterministic
	// function of PublishIntent.RunID + PublishIntent.Title, preserving compatibility
	// with canonical imported receipts and pre-M11.1 recovery.
	if trailerDisabled {
		var cb strings.Builder
		writeQuotedPolicyKV(&cb, "commit.trailer", "disabled")
		policyCanonical += cb.String()
	} else if trailerSessionID != run.ID {
		var cb strings.Builder
		writeQuotedPolicyKV(&cb, "commit.trailer.session_id", trailerSessionID)
		policyCanonical += cb.String()
	}
	policySum := sha256.Sum256([]byte(policyCanonical))
	policyDigest := hex.EncodeToString(policySum[:])

	intent := domain.PublishIntent{
		RunID:           run.ID,
		Action:          domain.GateActionPublish,
		GateKind:        req.GateKind,
		PatchSHA256:     patchSHA,
		BaseCommit:      baseCommit,
		Publisher:       p.Publisher.Name(),
		CanonicalTarget: canonicalTarget,
		HeadBranch:      branch,
		BaseBranch:      baseBranch,
		Title:           title,
		Body:            req.Body,
		Draft:           req.Draft,
		PolicyDigest:    policyDigest,
	}
	if err := intent.Validate(); err != nil {
		return PublishResult{}, security.InvalidInputError("invalid publish intent metadata")
	}
	intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
	intentDigest := hex.EncodeToString(intentSum[:])

	legacyIntent := intent
	legacyIntent.PolicyDigest = legacyPolicyDigest
	legacyIntentSum := sha256.Sum256([]byte(legacyIntent.CanonicalString()))
	legacyIntentDigest := hex.EncodeToString(legacyIntentSum[:])

	allowLegacyV5Resume := !trailerDisabled && trailerSessionID == run.ID
	activeIntentDigest := intentDigest
	activePolicyDigest := policyDigest
	isLegacyIntentResume := false
	if hasResumePub {
		switch {
		case resumePub.IntentDigest == intentDigest:
		case allowLegacyV5Resume && legacyIntentDigest != intentDigest && resumePub.IntentDigest == legacyIntentDigest && isRecoverableLegacyState(resumePub.State):
			isLegacyIntentResume = true
			activeIntentDigest = legacyIntentDigest
			activePolicyDigest = legacyPolicyDigest
		default:
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("resume parameters or policy do not match recorded publication intent")
		}
	}
	if hasResumePub && !recordsDirMatchesForResume(resumePub, recordsDir) {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("resume records_dir does not match recorded publication")
	}

	// Fast-path idempotent replay for already-published intents before mutating gates or locks.
	existingPub, hasExistingPub, err := p.Store.GetPublicationByIntent(ctx, activeIntentDigest)
	if err != nil {
		return PublishResult{}, err
	}
	if !hasResumePub && !hasExistingPub && allowLegacyV5Resume && legacyIntentDigest != intentDigest {
		legacyPub, hasLegacyPub, lerr := p.Store.GetPublicationByIntent(ctx, legacyIntentDigest)
		if lerr != nil {
			return PublishResult{}, lerr
		}
		if hasLegacyPub && isRecoverableLegacyState(legacyPub.State) {
			existingPub = legacyPub
			hasExistingPub = true
			if legacyPub.State != domain.PublicationStatePublished {
				isLegacyIntentResume = true
				activeIntentDigest = legacyIntentDigest
				activePolicyDigest = legacyPolicyDigest
			}
		}
	}
	effectiveCommitMsg := commitMessage
	if hasExistingPub && !recordsDirMatchesForResume(existingPub, recordsDir) {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("publish records_dir does not match existing publication")
	}
	if hasExistingPub && existingPub.State == domain.PublicationStatePublished {
		if existingPub.ReservationID != "" {
			_ = p.Store.FinalizePublishReservation(ctx, existingPub.ReservationID, true, nowFn().UTC())
		}
		return publicationToResult(existingPub, scopeRep.Files), nil
	}

	hasPriorInFlight := hasExistingPub && existingPub.ReservationID != "" &&
		(existingPub.State == domain.PublicationStateReserved ||
			existingPub.State == domain.PublicationStatePushPending ||
			existingPub.State == domain.PublicationStatePushed ||
			existingPub.State == domain.PublicationStatePRPending ||
			existingPub.State == domain.PublicationStateReconciliationRequired)

	if !hasPriorInFlight && mode == domain.RunModeChore && budget != nil {
		if _, perr := gate.CheckPacing(ctx, p.Store, *budget, req.Assignee, effectiveChannel, nowFn().UTC()); perr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, perr
		}
	}

	if req.RequireApprovedGate || req.GateKind != "" {
		approved, gerr := p.hasApprovedGate(ctx, run.ID, req.GateKind, intentDigest)
		if gerr != nil {
			return PublishResult{}, gerr
		}
		if !approved && isLegacyIntentResume {
			approved, gerr = p.hasApprovedGate(ctx, run.ID, req.GateKind, legacyIntentDigest)
			if gerr != nil {
				return PublishResult{}, gerr
			}
		}
		if !approved {
			var blockedGateID string
			if req.GateKind != "" {
				q := gate.NewQueue(p.Store, backstop, nowFn)
				var exResID, exIntent string
				if hasPriorInFlight {
					exResID = existingPub.ReservationID
					exIntent = existingPub.IntentDigest
				}
				queued, qerr := p.enqueuePublishGate(ctx, q, req, intent, intentDigest, mode, effectiveChannel, budget, exResID, exIntent)
				if qerr != nil {
					return PublishResult{}, qerr
				}
				blockedGateID = queued.ID
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{
				RunID:         run.ID,
				Mode:          mode,
				Publisher:     p.Publisher.Name(),
				BaseCommit:    baseCommit,
				IntentDigest:  intentDigest,
				Branch:        branch,
				BlockedGateID: blockedGateID,
			}, security.GateBlockedError("run lacks an approved governance gate matching publish intent")
		}
	}

	pubID, idErr := newPublicationID()
	if idErr != nil {
		return PublishResult{}, idErr
	}
	resID, rerr := newPublishReservationID()
	if rerr != nil {
		return PublishResult{}, rerr
	}
	ownerID, oerr := newPublicationLockOwner()
	if oerr != nil {
		return PublishResult{}, oerr
	}
	commitTimestamp := now.UTC().Format(time.RFC3339)
	lockNow := nowFn().UTC()
	candidatePub := domain.Publication{
		ID:              pubID,
		RunID:           run.ID,
		IntentDigest:    activeIntentDigest,
		State:           domain.PublicationStatePrepared,
		Mode:            mode,
		GateKind:        req.GateKind,
		PolicyDigest:    activePolicyDigest,
		CanonicalTarget: canonicalTarget,
		Publisher:       p.Publisher.Name(),
		APIBaseURL:      apiBaseURL,
		RecordsDir:      recordsDir,
		Channel:         effectiveChannel,
		Repo:            prRepo,
		Remote:          pushRemote,
		HeadBranch:      branch,
		BaseBranch:      baseBranch,
		BaseCommit:      baseCommit,
		PatchSHA256:     patchSHA,
		CommitTimestamp: commitTimestamp,
		Title:           title,
		Body:            req.Body,
		Draft:           req.Draft,
		VerifyCommands:  append([]string(nil), verifyCmds...),
		VerifyRunner:    strings.ToLower(strings.TrimSpace(req.VerifyRunner)),
		CreatedAt:       lockNow,
		UpdatedAt:       lockNow,
	}

	var beginOpts []store.BeginPublicationOptions
	if isLegacyIntentResume {
		beginOpts = append(beginOpts, store.BeginPublicationOptions{
			RequireExistingRecoverable: true,
			ConflictingIntentDigest:    intentDigest,
		})
	} else if allowLegacyV5Resume && legacyIntentDigest != intentDigest {
		beginOpts = append(beginOpts, store.BeginPublicationOptions{
			ConflictingIntentDigest: legacyIntentDigest,
		})
	}
	pub, alreadyPublished, err := p.Store.BeginPublicationAttempt(ctx, candidatePub, resID, ownerID, publicationLockTTL, budget, lockNow, beginOpts...)
	if err != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, err
	}
	if alreadyPublished {
		return publicationToResult(pub, scopeRep.Files), nil
	}
	if isLegacyIntentResume || !verifyBindingStable {
		// Force fresh verification against the current trusted runner and environment
		// when recovering a legacy v5 intent digest or using an opaque custom runner.
		pub.Verified = false
		pub.VerifyEvidence = domain.VerifyEvidence{}
	}
	if (pub.RecordsDir != "" || recordsDir != "") && recordsDir != pub.RecordsDir {
		_ = p.Store.ReleasePublicationLock(context.Background(), pub.ID, ownerID)
		p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, security.GateBlockedError("publish records_dir does not match existing publication")
	}

	defer func() {
		if result.PublicationID == "" {
			result.PublicationID = pub.ID
			result.RunID = pub.RunID
			result.State = pub.State
			result.IntentDigest = pub.IntentDigest
		}
	}()

	// Keep the exclusive publication lock renewed throughout verify/push/PR operations,
	// cancelling in-flight work if ownership is ever lost.
	opCtx, cancelOp := context.WithCancel(ctx)
	renewStop := make(chan struct{})
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		interval := publicationLockTTL / 3
		if interval <= 0 {
			interval = time.Minute
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-renewStop:
				return
			case <-opCtx.Done():
				return
			case <-ticker.C:
				if rerr := p.Store.RenewPublicationLock(opCtx, pub.ID, ownerID, publicationLockTTL, nowFn().UTC()); errors.Is(rerr, security.ErrGateBlocked) {
					cancelOp()
					return
				}
			}
		}
	}()
	defer func() {
		close(renewStop)
		<-renewDone
		cancelOp()
		_ = p.Store.ReleasePublicationLock(context.Background(), pub.ID, ownerID)
	}()

	isRecovering := pub.State == domain.PublicationStatePushPending ||
		pub.State == domain.PublicationStatePushed ||
		pub.State == domain.PublicationStatePRPending ||
		pub.State == domain.PublicationStateReconciliationRequired
	if pub.CommitTimestamp != "" {
		commitTimestamp = pub.CommitTimestamp
	} else if !isRecovering {
		pub.CommitTimestamp = commitTimestamp
	}

	transitionPubCtx := func(txCtx context.Context, next domain.PublicationState, lastErr string) error {
		prev := pub.State
		pub.State = next
		pub.LastError = lastErr
		localNow := nowFn().UTC()
		if localNow.After(pub.UpdatedAt) {
			pub.UpdatedAt = localNow
		}
		if terr := p.Store.TransitionPublication(txCtx, pub, ownerID, prev, publicationLockTTL, localNow); terr != nil {
			pub.State = prev
			return terr
		}
		return nil
	}
	transitionPub := func(next domain.PublicationState, lastErr string) error {
		return transitionPubCtx(ctx, next, lastErr)
	}
	transitionPubDurably := func(next domain.PublicationState, lastErr string) error {
		// Confirmed remote commits must be persisted even if the caller cancels
		// right after InspectBranch or PushBranch succeeds so retries never treat
		// a deleted remote branch as never pushed.
		dCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		return transitionPubCtx(dCtx, next, lastErr)
	}

	enteredExternalEffect := isRecovering

	// Validate and clear malformed persisted timestamps BEFORE any recovery dispatch
	// (including divergent-tip branches that bypass verifyRecoveredCommit) so
	// TransitionPublication never fails validation and strands the row.
	if isRecovering && pub.CommitTimestamp != "" {
		if _, terr := time.Parse(time.RFC3339, pub.CommitTimestamp); terr != nil {
			pub.CommitTimestamp = ""
			if txErr := transitionPub(domain.PublicationStateReconciliationRequired, "invalid_commit_timestamp"); txErr != nil {
				return PublishResult{}, errors.Join(security.GateBlockedError("publication has invalid commit_timestamp; cannot reconcile publication"), txErr)
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("publication has invalid commit_timestamp; cannot reconcile publication")
		}
	}

	evidence := pub.VerifyEvidence
	if evidence.PatchSHA256 == "" {
		evidence = domain.VerifyEvidence{
			BaseCommit:  baseCommit,
			PatchSHA256: patchSHA,
			Verified:    false,
		}
	}

	reconciler, canReconcile := p.Publisher.(PublisherReconciler)
	pairInspector, canInspectPair := p.Publisher.(BranchPairInspector)
	verifyBaseBranchUnchanged := func(ctxCheck context.Context) error {
		if !canReconcile {
			return nil
		}
		baseState, bierr := reconciler.InspectBranch(ctxCheck, PushBranchRequest{
			WorkDir:    mirror.Dir,
			Remote:     pushRemote,
			Branch:     baseBranch,
			BaseBranch: baseBranch,
		})
		if bierr != nil {
			return bierr
		}
		if !baseState.Exists || baseState.CommitSHA != trustedBaseTip {
			return security.GateBlockedError("base branch tip changed during publish; manual reconciliation required")
		}
		return nil
	}
	verifyBaseAndHeadUnchanged := func(ctxCheck context.Context, expectedHeadSHA, headReason string) error {
		if !canReconcile {
			return nil
		}
		pairReq := PushBranchRequest{
			WorkDir:    mirror.Dir,
			Remote:     pushRemote,
			Branch:     branch,
			BaseBranch: baseBranch,
		}
		var pair BranchPairState
		if canInspectPair {
			var pierr error
			pair, pierr = pairInspector.InspectBranches(ctxCheck, pairReq)
			if pierr != nil {
				return pierr
			}
		} else {
			baseState, bierr := reconciler.InspectBranch(ctxCheck, PushBranchRequest{
				WorkDir:    mirror.Dir,
				Remote:     pushRemote,
				Branch:     baseBranch,
				BaseBranch: baseBranch,
			})
			if bierr != nil {
				return bierr
			}
			headState, hierr := reconciler.InspectBranch(ctxCheck, pairReq)
			if hierr != nil {
				return hierr
			}
			pair = BranchPairState{Base: baseState, Head: headState}
		}
		if !pair.Base.Exists || pair.Base.CommitSHA != trustedBaseTip {
			_ = transitionPubCtx(ctxCheck, domain.PublicationStateReconciliationRequired, "base_branch_changed")
			p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return security.GateBlockedError("base branch tip changed during publish; manual reconciliation required")
		}
		if !pair.Head.Exists || expectedHeadSHA == "" || pair.Head.CommitSHA != expectedHeadSHA {
			_ = transitionPubCtx(ctxCheck, domain.PublicationStateReconciliationRequired, headReason)
			p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return security.GateBlockedError("remote head branch diverged during publish; manual reconciliation required")
		}
		return nil
	}
	verifyPRCommitMatch := func(ctxCheck context.Context, pr PRResult) error {
		// Built-in GitHub REST PR responses always include head.sha and base.sha; requiring
		// them catches --remote A / --github-repo B mismatches where ls-remote only inspected A.
		// Match concrete *GitHubPublisher rather than Name() so CommandPublisher plugins named
		// "github" are not misclassified.
		_, requireSHAs := p.Publisher.(*GitHubPublisher)
		if (requireSHAs && pr.HeadSHA == "") || (pr.HeadSHA != "" && pr.HeadSHA != pub.CommitSHA) {
			_ = transitionPubCtx(ctxCheck, domain.PublicationStateReconciliationRequired, "remote_head_changed")
			p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return security.GateBlockedError("pull request head commit does not match verified commit; manual reconciliation required")
		}
		if (requireSHAs && pr.BaseSHA == "") || (pr.BaseSHA != "" && pr.BaseSHA != trustedBaseTip) {
			_ = transitionPubCtx(ctxCheck, domain.PublicationStateReconciliationRequired, "base_branch_changed")
			p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return security.GateBlockedError("pull request base commit does not match verified base tip; manual reconciliation required")
		}
		return nil
	}
	verifyRecoveredCommit := func(remoteSHA string) (string, error) {
		prevExpected := pub.ExpectedCommitSHA
		if strings.TrimSpace(pub.ExpectedCommitSHA) == "" {
			pub.ExpectedCommitSHA = remoteSHA
		}
		// Persist the confirmed remote SHA transactionally before any timestamp check,
		// commit reconstruction, or verification so any failure (including a transient
		// mirror checkout error, verify failure, or post-verify InspectBranch timeout)
		// cannot leave push_pending/reconciliation_required without CommitSHA and allow
		// recreating the branch on retry.
		if pub.CommitSHA != remoteSHA {
			prevCommitSHA := pub.CommitSHA
			pub.CommitSHA = remoteSHA
			if terr := transitionPubDurably(pub.State, pub.LastError); terr != nil {
				pub.ExpectedCommitSHA = prevExpected
				pub.CommitSHA = prevCommitSHA
				return "", terr
			}
		}
		if pub.CommitTimestamp == "" {
			if terr := transitionPub(domain.PublicationStateReconciliationRequired, "missing_commit_timestamp"); terr != nil {
				return "", errors.Join(security.GateBlockedError("publication missing commit_timestamp; cannot verify remote commit"), terr)
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return "", security.GateBlockedError("publication missing commit_timestamp; cannot verify remote commit")
		}
		if _, terr := time.Parse(time.RFC3339, pub.CommitTimestamp); terr != nil {
			pub.CommitTimestamp = ""
			if txErr := transitionPub(domain.PublicationStateReconciliationRequired, "invalid_commit_timestamp"); txErr != nil {
				return "", errors.Join(security.GateBlockedError("publication has invalid commit_timestamp; cannot verify remote commit"), txErr)
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return "", security.GateBlockedError("publication has invalid commit_timestamp; cannot verify remote commit")
		}
		reconstructedSHA, reason, rerr := p.reconstructExpectedCommit(opCtx, mirror.Dir, branch, patch, effectiveCommitMsg, commitTimestamp)
		if rerr != nil {
			_ = transitionPub(domain.PublicationStateReconciliationRequired, reason)
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return "", rerr
		}
		if reconstructedSHA != remoteSHA && allowLegacyV5Resume && effectiveCommitMsg != title {
			// Support deterministic crash recovery of pre-M11.1 in-flight publications
			// whose remote commit was created with raw title (before OAP-Session-ID trailers).
			if _, derr := runIsolatedGitCmd(opCtx, mirror.Dir, nil, "checkout", "-q", "--detach", baseCommit); derr == nil {
				if legacySHA, _, lerr := p.reconstructExpectedCommit(opCtx, mirror.Dir, branch, patch, title, commitTimestamp); lerr == nil && legacySHA == remoteSHA {
					reconstructedSHA = legacySHA
				}
			}
		}
		if reconstructedSHA != remoteSHA {
			_ = transitionPub(domain.PublicationStateReconciliationRequired, "remote branch tip does not match expected commit")
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return "", security.GateBlockedError("remote branch diverged from expected commit; manual reconciliation required")
		}
		if len(verifyCmds) > 0 && !pub.Verified {
			origGitCfg, origGitCfgPresent, cfgReadErr := readMirrorGitConfig(mirror.Dir)
			if cfgReadErr != nil {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "git_config_unreadable")
				return "", cfgReadErr
			}
			evidence, rerr = sandbox.VerifyPatch(opCtx, verifyRunner, sandbox.VerifyPatchSpec{
				RunID:            run.ID,
				BaseRepoDir:      mirror.Dir,
				BaseCommit:       baseCommit,
				RepoConfig:       verifyPrepCfg,
				ResourceCeilings: req.ResourceCeilings,
				Patch:            patch,
				Commands:         verifyCmds,
				Timeout:          req.VerifyTimeout,
				Backstop:         backstop,
			})
			if rerr != nil {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "verify_failed")
				p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return "", rerr
			}
			postVerifySHA, serr := headCommitSHA(opCtx, mirror.Dir)
			if serr != nil || postVerifySHA != reconstructedSHA {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "mirror_head_changed")
				p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
				if serr != nil {
					return "", serr
				}
				return "", security.GateBlockedError("mirror HEAD commit changed unexpectedly during verify")
			}
			if cerr := verifyMirrorGitConfigUnchanged(mirror.Dir, origGitCfg, origGitCfgPresent); cerr != nil {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "mirror_config_changed")
				p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return "", cerr
			}
			if verr := verifyBaseAndHeadUnchanged(opCtx, reconstructedSHA, "remote branch tip changed during verify"); verr != nil {
				return "", verr
			}
			pub.Verified = evidence.Verified
			pub.VerifyEvidence = evidence
		}
		return reconstructedSHA, nil
	}

	// Reconcile any prior ambiguous push/PR state before repeating external side effects.
	needPush := true
	needPR := true
	if isRecovering {
		switch pub.State {
		case domain.PublicationStatePushPending, domain.PublicationStateReconciliationRequired:
			if !canReconcile {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "publisher does not support automated reconciliation")
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("publication requires manual reconciliation before retrying")
			}
			remoteState, ierr := reconciler.InspectBranch(opCtx, PushBranchRequest{
				WorkDir:    mirror.Dir,
				Remote:     pushRemote,
				Branch:     branch,
				BaseBranch: baseBranch,
			})
			if ierr != nil {
				return PublishResult{}, ierr
			}
			expectedTip := strings.TrimSpace(pub.ExpectedCommitSHA)
			if expectedTip == "" {
				expectedTip = strings.TrimSpace(pub.CommitSHA)
			}
			switch {
			case remoteState.Exists && expectedTip != "" && remoteState.CommitSHA == expectedTip:
				reconstructedSHA, verr := verifyRecoveredCommit(remoteState.CommitSHA)
				if verr != nil {
					return PublishResult{}, verr
				}
				pub.CommitSHA = reconstructedSHA
				if err := transitionPubDurably(domain.PublicationStatePushed, ""); err != nil {
					return PublishResult{}, err
				}
				needPush = false
			case remoteState.Exists:
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "remote branch tip does not match expected commit")
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("remote branch diverged from expected commit; manual reconciliation required")
			case strings.TrimSpace(pub.CommitSHA) != "":
				// Push was already confirmed (CommitSHA persisted), yet the remote branch
				// no longer exists (e.g. deleted or merged remotely); fail closed instead
				// of silently recreating the branch.
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "remote branch missing after confirmed push")
				p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("remote branch missing after confirmed push; manual reconciliation required")
			case strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0:
				// A PR receipt was already recorded without a confirmed CommitSHA and the
				// remote branch is missing; fail closed instead of recreating the branch
				// and opening a duplicate PR.
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "recorded_pr_missing_remote_branch")
				p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("remote branch missing for publication with recorded PR; manual reconciliation required")
			default:
				// Branch does not exist on remote yet; safe to reconstruct commit and push.
				needPush = true
			}
		case domain.PublicationStatePushed:
			if !canReconcile {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "publisher cannot inspect remote branch before resuming PR")
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("publication requires manual reconciliation before retrying")
			}
			remoteState, ierr := reconciler.InspectBranch(opCtx, PushBranchRequest{
				WorkDir:    mirror.Dir,
				Remote:     pushRemote,
				Branch:     branch,
				BaseBranch: baseBranch,
			})
			if ierr != nil {
				return PublishResult{}, ierr
			}
			expectedTip := strings.TrimSpace(pub.CommitSHA)
			if expectedTip == "" {
				expectedTip = strings.TrimSpace(pub.ExpectedCommitSHA)
			}
			if !remoteState.Exists || expectedTip == "" || remoteState.CommitSHA != expectedTip {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "remote branch tip changed after push")
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("remote branch diverged from expected commit; manual reconciliation required")
			}
			wasVerified := pub.Verified
			reconstructedSHA, verr := verifyRecoveredCommit(remoteState.CommitSHA)
			if verr != nil {
				return PublishResult{}, verr
			}
			pub.CommitSHA = reconstructedSHA
			if !wasVerified && pub.Verified {
				if err := transitionPub(domain.PublicationStatePushed, ""); err != nil {
					return PublishResult{}, err
				}
			}
			needPush = false
		case domain.PublicationStatePRPending:
			if !canReconcile {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "publisher does not support automated PR reconciliation")
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("publication requires manual reconciliation before retrying")
			}
			remoteState, ierr := reconciler.InspectBranch(opCtx, PushBranchRequest{
				WorkDir:    mirror.Dir,
				Remote:     pushRemote,
				Branch:     branch,
				BaseBranch: baseBranch,
			})
			if ierr != nil {
				return PublishResult{}, ierr
			}
			expectedTip := strings.TrimSpace(pub.CommitSHA)
			if expectedTip == "" {
				expectedTip = strings.TrimSpace(pub.ExpectedCommitSHA)
			}
			if !remoteState.Exists || expectedTip == "" || remoteState.CommitSHA != expectedTip {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "remote branch tip changed during PR recovery")
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("remote branch diverged from expected commit; manual reconciliation required")
			}
			wasVerified := pub.Verified
			reconstructedSHA, verr := verifyRecoveredCommit(remoteState.CommitSHA)
			if verr != nil {
				return PublishResult{}, verr
			}
			pub.CommitSHA = reconstructedSHA
			if !wasVerified && pub.Verified {
				if err := transitionPub(domain.PublicationStatePRPending, ""); err != nil {
					return PublishResult{}, err
				}
			}
			needPush = false
		case domain.PublicationStatePrepared,
			domain.PublicationStateReserved,
			domain.PublicationStatePublished,
			domain.PublicationStateFailed:
			// Pre-effect and terminal states are handled before entering recovery.
		}

		if !needPush && canReconcile {
			recordedPRID := strings.TrimSpace(pub.PRID)
			recordedPRURL := strings.TrimSpace(pub.PRURL)
			recordedPRNumber := pub.PRNumber
			hadRecordedPR := recordedPRID != "" || recordedPRURL != "" || recordedPRNumber != 0
			if foundPR, ok, ferr := reconciler.FindOpenPR(opCtx, OpenPRRequest{
				Repo:       prRepo,
				Remote:     pushRemote,
				HeadBranch: branch,
				BaseBranch: baseBranch,
				Title:      title,
				Body:       req.Body,
				Draft:      req.Draft,
			}); ferr != nil {
				return PublishResult{}, ferr
			} else if ok {
				if (recordedPRID != "" && strings.TrimSpace(foundPR.ID) != recordedPRID) ||
					(recordedPRURL != "" && strings.TrimSpace(foundPR.URL) != recordedPRURL) ||
					(recordedPRNumber != 0 && foundPR.Number != recordedPRNumber) {
					_ = transitionPub(domain.PublicationStateReconciliationRequired, "recorded_pr_mismatch")
					p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
					return PublishResult{}, security.GateBlockedError("open PR does not match recorded PR receipt; manual reconciliation required")
				}
				inMemGitLocal := isInMemoryGitLocal(p.Publisher)
				if !inMemGitLocal {
					pub.PRID = foundPR.ID
					pub.PRNumber = foundPR.Number
					pub.PRURL = foundPR.URL
					pub.PRDraft = foundPR.Draft
					// Persist newly discovered PR coordinates before fallible post-discovery checks so a
					// transient inspection failure never drops the receipt and risks duplicate PR creation.
					hasFoundPR := strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0
					if hasFoundPR &&
						(strings.TrimSpace(pub.PRID) != recordedPRID || strings.TrimSpace(pub.PRURL) != recordedPRURL || pub.PRNumber != recordedPRNumber) {
						if err := transitionPubDurably(domain.PublicationStatePRPending, pub.LastError); err != nil {
							return PublishResult{}, err
						}
					}
				}
				if verr := verifyPRCommitMatch(opCtx, foundPR); verr != nil {
					return PublishResult{}, verr
				}
				if verr := verifyBaseAndHeadUnchanged(opCtx, pub.CommitSHA, "remote_head_changed"); verr != nil {
					return PublishResult{}, verr
				}
				if inMemGitLocal {
					pub.PRID = foundPR.ID
					pub.PRNumber = foundPR.Number
					pub.PRURL = foundPR.URL
					pub.PRDraft = foundPR.Draft
				}
				if err := transitionPubDurably(domain.PublicationStatePublished, ""); err != nil {
					return PublishResult{}, err
				}
				p.recordAudit(now, run.ID, prRepo, branch, "allow", p.Publisher.Name())
				return publicationToResult(pub, scopeRep.Files), nil
			} else if hadRecordedPR {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "recorded_pr_not_open")
				p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("recorded PR is no longer open; manual reconciliation required")
			}
		}
	}

	markPreEffectFailed := func(reason string) error {
		if enteredExternalEffect {
			return nil
		}
		// Use an independent bounded context so a cancelled caller ctx never leaks the
		// Chore pacing reservation while releasing the publication lock.
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		prev := pub.State
		pub.State = domain.PublicationStateFailed
		pub.LastError = reason
		localNow := nowFn().UTC()
		if localNow.After(pub.UpdatedAt) {
			pub.UpdatedAt = localNow
		}
		if terr := p.Store.TransitionPublication(cleanCtx, pub, ownerID, prev, publicationLockTTL, localNow); terr != nil {
			pub.State = prev
			return terr
		}
		return nil
	}

	if needPush {
		pinnedExpected := strings.TrimSpace(pub.ExpectedCommitSHA)
		pinnedCommit := strings.TrimSpace(pub.CommitSHA)
		hasPinnedCommit := isRecovering && (pinnedExpected != "" || pinnedCommit != "")
		if pub.CommitTimestamp != "" {
			if _, terr := time.Parse(time.RFC3339, pub.CommitTimestamp); terr != nil {
				if isRecovering {
					pub.CommitTimestamp = ""
					if txErr := transitionPub(domain.PublicationStateReconciliationRequired, "invalid_commit_timestamp"); txErr != nil {
						return PublishResult{}, errors.Join(security.GateBlockedError("publication has invalid commit_timestamp; cannot reconstruct commit"), txErr)
					}
					p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
					return PublishResult{}, security.GateBlockedError("publication has invalid commit_timestamp; cannot reconstruct commit")
				}
				return PublishResult{}, errors.Join(security.InvalidInputError("publication has invalid commit_timestamp"), markPreEffectFailed("invalid_commit_timestamp"))
			}
		} else if hasPinnedCommit {
			if txErr := transitionPub(domain.PublicationStateReconciliationRequired, "missing_commit_timestamp"); txErr != nil {
				return PublishResult{}, errors.Join(security.GateBlockedError("publication missing commit_timestamp; cannot reconstruct pinned commit"), txErr)
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("publication missing commit_timestamp; cannot reconstruct pinned commit")
		}
		expectedSHA, reason, err := p.reconstructExpectedCommit(opCtx, mirror.Dir, branch, patch, effectiveCommitMsg, commitTimestamp)
		if err != nil {
			if reason == "gitignore_divergence" {
				p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
			}
			return PublishResult{}, errors.Join(err, markPreEffectFailed(reason))
		}
		pinnedMismatch := hasPinnedCommit && ((pinnedExpected != "" && expectedSHA != pinnedExpected) || (pinnedCommit != "" && expectedSHA != pinnedCommit))
		if pinnedMismatch && allowLegacyV5Resume && effectiveCommitMsg != title {
			// Support deterministic crash recovery of pre-M11.1 push_pending publications
			// pinned to the raw title commit SHA prior to OAP-Session-ID trailers.
			if _, derr := runIsolatedGitCmd(opCtx, mirror.Dir, nil, "checkout", "-q", "--detach", baseCommit); derr == nil {
				if legacySHA, _, lerr := p.reconstructExpectedCommit(opCtx, mirror.Dir, branch, patch, title, commitTimestamp); lerr == nil {
					if (pinnedExpected == "" || legacySHA == pinnedExpected) && (pinnedCommit == "" || legacySHA == pinnedCommit) {
						expectedSHA = legacySHA
						effectiveCommitMsg = title
						pinnedMismatch = false
					}
				}
			}
		}
		if pinnedMismatch {
			_ = transitionPub(domain.PublicationStateReconciliationRequired, "reconstructed_commit_mismatch")
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("reconstructed commit does not match pinned publication commit")
		}
		origGitCfg, origGitCfgPresent, cfgReadErr := readMirrorGitConfig(mirror.Dir)
		if cfgReadErr != nil {
			return PublishResult{}, errors.Join(cfgReadErr, markPreEffectFailed("git_config_unreadable"))
		}

		if len(verifyCmds) > 0 && !pub.Verified {
			evidence, err = sandbox.VerifyPatch(opCtx, verifyRunner, sandbox.VerifyPatchSpec{
				RunID:            run.ID,
				BaseRepoDir:      mirror.Dir,
				BaseCommit:       baseCommit,
				RepoConfig:       verifyPrepCfg,
				ResourceCeilings: req.ResourceCeilings,
				Patch:            patch,
				Commands:         verifyCmds,
				Timeout:          req.VerifyTimeout,
				Backstop:         backstop,
			})
			if err != nil {
				p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, errors.Join(err, markPreEffectFailed("verify_failed"))
			}
		}

		postVerifySHA, err := headCommitSHA(opCtx, mirror.Dir)
		if err != nil {
			return PublishResult{}, errors.Join(err, markPreEffectFailed("post_verify_sha_failed"))
		}
		if postVerifySHA != expectedSHA {
			p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, errors.Join(security.GateBlockedError("mirror HEAD commit changed unexpectedly during verify"), markPreEffectFailed("mirror_head_changed"))
		}
		if err := verifyMirrorGitConfigUnchanged(mirror.Dir, origGitCfg, origGitCfgPresent); err != nil {
			p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, errors.Join(err, markPreEffectFailed("mirror_config_changed"))
		}
		if berr := verifyBaseBranchUnchanged(opCtx); berr != nil {
			if errors.Is(berr, security.ErrGateBlocked) {
				p.recordAudit(nowFn().UTC(), run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			}
			return PublishResult{}, errors.Join(berr, markPreEffectFailed("base_branch_changed"))
		}

		if mode == domain.RunModeChore {
			if werr := evaluatePublishWindows(nowFn().UTC(), baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
				p.recordAudit(nowFn().UTC(), run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, errors.Join(werr, markPreEffectFailed("publish_window_closed"))
			}
		}

		// Persist push_pending with deterministic ExpectedCommitSHA and CommitTimestamp BEFORE issuing PushBranch.
		origCommitTimestamp := pub.CommitTimestamp
		origExpectedCommitSHA := pub.ExpectedCommitSHA
		origVerified := pub.Verified
		origVerifyEvidence := pub.VerifyEvidence
		if strings.TrimSpace(pub.CommitTimestamp) == "" {
			pub.CommitTimestamp = commitTimestamp
		}
		pub.ExpectedCommitSHA = expectedSHA
		pub.Verified = evidence.Verified
		pub.VerifyEvidence = evidence
		if err := transitionPub(domain.PublicationStatePushPending, ""); err != nil {
			// Restore pre-effect fields before marking failed so retries of the same intent
			// are never blocked by commit pins left from an uncommitted push_pending transition.
			pub.CommitTimestamp = origCommitTimestamp
			pub.ExpectedCommitSHA = origExpectedCommitSHA
			pub.Verified = origVerified
			pub.VerifyEvidence = origVerifyEvidence
			return PublishResult{}, errors.Join(err, markPreEffectFailed("push_pending_transition_failed"))
		}
		enteredExternalEffect = true
		if mode == domain.RunModeChore {
			if werr := evaluatePublishWindows(nowFn().UTC(), baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "publish_window_closed")
				p.recordAudit(nowFn().UTC(), run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, werr
			}
		}

		pushRes, err := p.Publisher.PushBranch(opCtx, PushBranchRequest{
			WorkDir:       mirror.Dir,
			Remote:        pushRemote,
			Branch:        branch,
			BaseBranch:    baseBranch,
			CommitMessage: effectiveCommitMsg,
		})
		if err != nil {
			_ = transitionPub(domain.PublicationStatePushPending, "push_branch_failed")
			p.recordAudit(now, run.ID, prRepo, branch, "error", p.Publisher.Name())
			return PublishResult{}, err
		}
		trimmedPushSHA := strings.TrimSpace(pushRes.CommitSHA)
		if trimmedPushSHA != expectedSHA {
			if validateCommitSHA(trimmedPushSHA) == nil {
				pub.CommitSHA = trimmedPushSHA
			} else {
				pub.CommitSHA = expectedSHA
			}
			_ = transitionPubDurably(domain.PublicationStateReconciliationRequired, "pushed_sha_mismatch")
			p.recordAudit(now, run.ID, prRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("pushed commit SHA does not match verified commit")
		}

		pub.CommitSHA = trimmedPushSHA
		if err := transitionPubDurably(domain.PublicationStatePushed, ""); err != nil {
			return PublishResult{}, err
		}
	}

	var prRes PRResult
	if needPR {
		if mode == domain.RunModeChore {
			if werr := evaluatePublishWindows(nowFn().UTC(), baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
				p.recordAudit(nowFn().UTC(), run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, werr
			}
		}
		if err := transitionPub(domain.PublicationStatePRPending, ""); err != nil {
			return PublishResult{}, err
		}
		enteredExternalEffect = true
		if mode == domain.RunModeChore {
			if werr := evaluatePublishWindows(nowFn().UTC(), baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
				_ = transitionPub(domain.PublicationStateReconciliationRequired, "publish_window_closed")
				p.recordAudit(nowFn().UTC(), run.ID, prRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, werr
			}
		}
		if canReconcile {
			if verr := verifyBaseAndHeadUnchanged(opCtx, pub.CommitSHA, "remote_head_changed"); verr != nil {
				return PublishResult{}, verr
			}
			if mode == domain.RunModeChore {
				if werr := evaluatePublishWindows(nowFn().UTC(), baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
					_ = transitionPub(domain.PublicationStateReconciliationRequired, "publish_window_closed")
					p.recordAudit(nowFn().UTC(), run.ID, prRepo, branch, "deny", p.Publisher.Name())
					return PublishResult{}, werr
				}
			}
		}

		prRes, err = p.Publisher.OpenPR(opCtx, OpenPRRequest{
			Repo:       prRepo,
			Remote:     pushRemote,
			HeadBranch: branch,
			BaseBranch: baseBranch,
			Title:      title,
			Body:       req.Body,
			Draft:      req.Draft,
		})
		if err != nil {
			_ = transitionPub(domain.PublicationStatePRPending, "open_pr_failed")
			p.recordAudit(now, run.ID, prRepo, branch, "error", p.Publisher.Name())
			return PublishResult{}, err
		}

		// Skip persisting PR coordinates before post-OpenPR checks for in-memory-only
		// git-local publishers so synthetic PRs never leak into reconciliation_required
		// and stall recovery across restarts.
		inMemGitLocal := isInMemoryGitLocal(p.Publisher)
		if !inMemGitLocal {
			pub.PRID = prRes.ID
			pub.PRNumber = prRes.Number
			pub.PRURL = prRes.URL
			pub.PRDraft = prRes.Draft
			if strings.TrimSpace(pub.PRID) != "" || strings.TrimSpace(pub.PRURL) != "" || pub.PRNumber != 0 {
				if err := transitionPubDurably(domain.PublicationStatePRPending, pub.LastError); err != nil {
					return PublishResult{}, err
				}
			}
		}
		postCtx, postCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		prCheckErr := verifyPRCommitMatch(postCtx, prRes)
		if prCheckErr != nil {
			postCancel()
			return PublishResult{}, prCheckErr
		}
		if canReconcile {
			// Revalidate after OpenPR with a detached bounded context so a race between
			// pre-OpenPR inspection and PR creation never seals an immutable published receipt
			// for a superseded commit, while still tolerating caller cancel after OpenPR.
			verr := verifyBaseAndHeadUnchanged(postCtx, pub.CommitSHA, "remote_head_changed")
			postCancel()
			if verr != nil {
				return PublishResult{}, verr
			}
		} else {
			postCancel()
		}
		if inMemGitLocal {
			pub.PRID = prRes.ID
			pub.PRNumber = prRes.Number
			pub.PRURL = prRes.URL
			pub.PRDraft = prRes.Draft
		}
		// TransitionPublication(published) atomically commits pub.ReservationID into outbound_events.
		if err := transitionPubDurably(domain.PublicationStatePublished, ""); err != nil {
			return PublishResult{}, err
		}
	}

	p.recordAudit(now, run.ID, prRepo, branch, "allow", p.Publisher.Name())

	return publicationToResult(pub, scopeRep.Files), nil
}

func resolvePublishVerifyCaps(verifyRunner sandbox.Runner, prepCfg domain.RepoConfig, hostCeilings domain.SandboxResourceCaps, reqTimeout time.Duration) (domain.SandboxResourceCaps, error) {
	var runnerCeilings domain.SandboxResourceCaps
	if dr, ok := verifyRunner.(*sandbox.DockerRunner); ok && dr != nil {
		runnerCeilings = dr.ResourceCeilings
	}
	caps, err := domain.TightenSandboxResourceCaps(runnerCeilings, hostCeilings)
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid publish verify resource ceilings")
	}
	if reqTimeout > 0 {
		caps, err = domain.TightenSandboxResourceCaps(caps, domain.SandboxResourceCaps{VerifyTimeout: reqTimeout})
		if err != nil {
			return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid publish verify timeout")
		}
	}
	repoCaps, err := prepCfg.ResourceCaps()
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid base repo resource caps")
	}
	caps, err = domain.TightenSandboxResourceCaps(caps, repoCaps)
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid publish verify resource caps")
	}
	requestedTimeout := repoCaps.VerifyTimeout
	if reqTimeout > 0 && (requestedTimeout <= 0 || reqTimeout < requestedTimeout) {
		requestedTimeout = reqTimeout
	}
	if requestedTimeout <= 0 {
		requestedTimeout = sandbox.DefaultVerifyPatchTimeout
	}
	if caps.VerifyTimeout <= 0 || requestedTimeout < caps.VerifyTimeout {
		caps.VerifyTimeout = requestedTimeout
	}
	return caps, nil
}

func verifyRunnerPolicyBinding(verifyRunner sandbox.Runner, prepCfg domain.RepoConfig, effectiveCaps domain.SandboxResourceCaps) (suffix string, stable bool) {
	var vb strings.Builder
	switch r := verifyRunner.(type) {
	case *sandbox.DirectRunner:
		stable = true
		writeQuotedPolicyKV(&vb, "verify.runner", "direct")
	case *sandbox.DockerRunner:
		stable = true
		writeQuotedPolicyKV(&vb, "verify.runner", "docker")
		if defImg := strings.TrimSpace(r.DefaultImage); defImg != "" {
			writeQuotedPolicyKV(&vb, "verify.docker_default_image", defImg)
		}
	case *sandbox.CommandRunner:
		stable = true
		writeQuotedPolicyKV(&vb, "verify.runner", "command")
		if name := strings.TrimSpace(r.RunnerName); name != "" {
			writeQuotedPolicyKV(&vb, "verify.runner_name", name)
		}
		if r.Timeout > 0 {
			writeQuotedPolicyKV(&vb, "verify.runner_timeout", r.Timeout.String())
		}
		for i, arg := range r.Command {
			writeQuotedPolicyKV(&vb, "verify.runner_cmd."+strconv.Itoa(i+1), arg)
		}
	default:
		stable = false
		writeQuotedPolicyKV(&vb, "verify.runner", strings.ToLower(strings.TrimSpace(verifyRunner.Name())))
		writeQuotedPolicyKV(&vb, "verify.runner_opaque", "true")
	}
	if img := strings.TrimSpace(prepCfg.Image); img != "" {
		writeQuotedPolicyKV(&vb, "verify.image", img)
	}
	if df := strings.TrimSpace(prepCfg.Dockerfile); df != "" {
		writeQuotedPolicyKV(&vb, "verify.dockerfile", df)
	}
	for i, setupCmd := range prepCfg.Setup {
		if strings.TrimSpace(setupCmd) != "" {
			writeQuotedPolicyKV(&vb, "verify.setup."+strconv.Itoa(i+1), setupCmd)
		}
	}
	if mem := effectiveCaps.FormatDockerMemory(); mem != "" {
		writeQuotedPolicyKV(&vb, "verify.memory", mem)
	}
	if cpus := effectiveCaps.FormatDockerCPUs(); cpus != "" {
		writeQuotedPolicyKV(&vb, "verify.cpus", cpus)
	}
	if effectiveCaps.VerifyTimeout > 0 && effectiveCaps.VerifyTimeout != sandbox.DefaultVerifyPatchTimeout {
		writeQuotedPolicyKV(&vb, "verify.timeout", effectiveCaps.VerifyTimeout.String())
	}
	return vb.String(), stable
}

func writeQuotedPolicyKV(b *strings.Builder, k, v string) {
	b.WriteString(k)
	b.WriteByte('=')
	b.WriteString(strconv.Quote(v))
	b.WriteByte('\n')
}

func publicationToResult(pub domain.Publication, files []string) PublishResult {
	imported := pub.OriginPublicationID != ""
	verified := pub.Verified
	evidence := pub.VerifyEvidence
	if imported {
		// Do not present remote receipt verification claims as host-verified output.
		// The stored publication retains remote verification fields for inspection.
		verified = false
		evidence = domain.VerifyEvidence{}
	}
	return PublishResult{
		PublicationID:   pub.ID,
		State:           pub.State,
		ImportedReceipt: imported,
		RunID:           pub.RunID,
		Mode:            pub.Mode,
		Publisher:       pub.Publisher,
		BaseCommit:      pub.BaseCommit,
		IntentDigest:    pub.IntentDigest,
		Files:           files,
		Branch:          pub.HeadBranch,
		CommitSHA:       pub.CommitSHA,
		PR:              PRResult{ID: pub.PRID, Number: pub.PRNumber, URL: pub.PRURL, Draft: pub.PRDraft, HeadBranch: pub.HeadBranch, BaseBranch: pub.BaseBranch},
		Verified:        verified,
		VerifyEvidence:  evidence,
	}
}

func newPublicationID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", security.InvalidInputError("cannot generate publication identifier")
	}
	return "pub-" + hex.EncodeToString(raw[:]), nil
}

func newPublicationLockOwner() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", security.InvalidInputError("cannot generate publication lock owner")
	}
	return "owner-" + hex.EncodeToString(raw[:]), nil
}

func validateCommitSHA(sha string) error {
	trimmed := strings.TrimSpace(sha)
	if len(trimmed) < 7 || len(trimmed) > 64 {
		return security.InvalidInputError("invalid commit sha")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return security.InvalidInputError("invalid commit sha")
		}
	}
	return nil
}

func evaluateMonotonicScope(patch []byte, denied []string, allowLayers ...[]string) (gate.ScopeReport, error) {
	rep, err := gate.EvaluateDiffScope(patch, nil, denied)
	if err != nil {
		return rep, err
	}
	for _, allowed := range allowLayers {
		if len(allowed) == 0 {
			continue
		}
		rep, err = gate.EvaluateDiffScope(patch, allowed, denied)
		if err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func evaluatePublishWindows(now time.Time, windows ...*domain.PublishWindow) error {
	for _, win := range windows {
		if win == nil {
			continue
		}
		dec, err := gate.EvaluatePublishWindow(*win, now)
		if err != nil {
			return err
		}
		if !dec.Allowed {
			return security.GateBlockedError("chore publish blocked outside publish_window")
		}
	}
	return nil
}

func resolveVerifyRunner(mode domain.RunMode, prepCfg domain.RepoConfig, req PublishRequest, injected sandbox.Runner) (sandbox.Runner, error) {
	choice := strings.ToLower(strings.TrimSpace(req.VerifyRunner))
	var runner sandbox.Runner
	switch choice {
	case "", "auto":
		switch {
		case injected != nil:
			runner = injected
		case mode == domain.RunModeChore || strings.TrimSpace(prepCfg.Image) != "" || strings.TrimSpace(prepCfg.Dockerfile) != "":
			runner = &sandbox.DockerRunner{}
		default:
			runner = &sandbox.DirectRunner{}
		}
	case "docker":
		runner = &sandbox.DockerRunner{}
	case "direct":
		runner = &sandbox.DirectRunner{}
	case "command":
		if len(req.VerifyRunnerCmd) == 0 {
			return nil, security.InvalidInputError("verify runner command backend requires verify_runner_cmd")
		}
		runner = &sandbox.CommandRunner{Command: append([]string(nil), req.VerifyRunnerCmd...)}
	default:
		return nil, security.InvalidInputError("unsupported verify runner backend")
	}
	if mode == domain.RunModeChore && strings.EqualFold(strings.TrimSpace(runner.Name()), "direct") {
		return nil, security.GateBlockedError("chore publish verify requires isolated runner")
	}
	return runner, nil
}

func describePublisherTarget(pub Publisher) (apiBaseURL, recordsDir, defaultRepo string) {
	switch p := pub.(type) {
	case *GitHubPublisher:
		api := strings.TrimRight(strings.TrimSpace(p.APIBaseURL), "/")
		if api == "" {
			api = defaultGitHubAPIURL
		}
		return api, "", strings.TrimSpace(p.DefaultRepo)
	case *GitLocalPublisher:
		rd := strings.TrimSpace(p.RecordsDir)
		if rd != "" {
			if abs, err := filepath.Abs(rd); err == nil {
				rd = filepath.Clean(abs)
			} else {
				rd = filepath.Clean(rd)
			}
		}
		return "", rd, ""
	default:
		return "", "", ""
	}
}

func isInMemoryGitLocal(pub Publisher) bool {
	lp, ok := pub.(*GitLocalPublisher)
	return ok && strings.TrimSpace(lp.RecordsDir) == ""
}

func isRecoverableLegacyState(state domain.PublicationState) bool {
	switch state {
	case domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStatePRPending,
		domain.PublicationStateReconciliationRequired,
		domain.PublicationStatePublished:
		return true
	case domain.PublicationStatePrepared, domain.PublicationStateFailed:
		return false
	default:
		return false
	}
}

func recordsDirMatchesForResume(pub domain.Publication, want string) bool {
	return pub.RecordsDir == want || (pub.OriginPublicationID != "" && pub.RecordsDir == "")
}

func (p *PublishPipeline) reconstructExpectedCommit(
	ctx context.Context,
	mirrorDir, branch string,
	patch []byte,
	title, commitTimestamp string,
) (sha, failReason string, err error) {
	// Checkout feature branch, apply diff, verify tree, and commit deterministically
	// using the persisted CommitTimestamp so retries and recovered remote commits
	// produce the exact same Git commit SHA.
	if _, err := runIsolatedGitCmd(ctx, mirrorDir, nil, "checkout", "-q", "-B", branch); err != nil {
		return "", "mirror_checkout_failed", security.UpstreamFailedError("cannot prepare target branch in mirror")
	}
	if err := applyPatchClean(ctx, mirrorDir, patch); err != nil {
		return "", "patch_apply_failed", err
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(mirrorDir); err != nil {
		return "", "symlink_blocked", err
	}
	if err := sandbox.VerifyCleanWorkspaceTree(mirrorDir); err != nil {
		return "", "workspace_unclean", err
	}
	if _, err := runIsolatedGitCmd(ctx, mirrorDir, nil, "add", "-A"); err != nil {
		return "", "git_stage_failed", security.UpstreamFailedError("cannot stage patched files in mirror")
	}
	commitEnv := []string{
		"GIT_AUTHOR_NAME=oap",
		"GIT_AUTHOR_EMAIL=oap@local",
		"GIT_COMMITTER_NAME=oap",
		"GIT_COMMITTER_EMAIL=oap@local",
		"GIT_AUTHOR_DATE=" + commitTimestamp,
		"GIT_COMMITTER_DATE=" + commitTimestamp,
	}
	if _, err := runIsolatedGitCmd(ctx, mirrorDir, commitEnv,
		"commit", "-q", "--no-verify", "-m", title,
	); err != nil {
		return "", "git_commit_failed", security.UpstreamFailedError("cannot commit patched changes in mirror")
	}
	// Reject any .gitignore-induced verify-to-commit divergence before running verify or pushing.
	statusOut, serr := runIsolatedGitCmd(ctx, mirrorDir, nil, "status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching")
	if serr != nil || len(bytes.TrimSpace(statusOut)) > 0 {
		return "", "gitignore_divergence", security.PathDeniedError("mirror working tree contains uncommitted or ignored patch artifacts")
	}
	expectedSHA, err := headCommitSHA(ctx, mirrorDir)
	if err != nil {
		return "", "head_sha_failed", err
	}
	return expectedSHA, "", nil
}

func canonicalPublishTarget(repo, remote, apiBaseURL string) string {
	normPathOrURL := func(raw string) string {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return ""
		}
		if !strings.Contains(trimmed, "://") && !strings.Contains(trimmed, "@") && (strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, ".")) {
			if abs, err := filepath.Abs(trimmed); err == nil {
				return filepath.Clean(abs)
			}
		}
		return strings.TrimRight(trimmed, "/")
	}
	parts := make([]string, 0, 3)
	if r := normPathOrURL(remote); r != "" {
		parts = append(parts, "remote="+r)
	}
	if rp := normPathOrURL(repo); rp != "" {
		parts = append(parts, "repo="+rp)
	}
	if api := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/"); api != "" {
		parts = append(parts, "api="+api)
	}
	return strings.Join(parts, "|")
}

func newPublishReservationID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", security.InvalidInputError("cannot generate publish reservation identifier")
	}
	return "pubres-" + hex.EncodeToString(raw[:]), nil
}

func (p *PublishPipeline) hasApprovedGate(ctx context.Context, runID string, gateKind domain.GateKind, intentDigest string) (bool, error) {
	if !domain.IsHexSHA256(intentDigest) {
		return false, nil
	}
	gates, err := p.Store.ListGates(ctx, store.GateFilter{
		RunID:    runID,
		Kind:     gateKind,
		Decision: domain.GateDecisionApproved,
	})
	if err != nil {
		return false, err
	}
	for _, g := range gates {
		if strings.TrimSpace(g.Metadata["action"]) != string(domain.GateActionPublish) {
			continue
		}
		if strings.TrimSpace(g.Metadata["intent_digest"]) == intentDigest {
			return true, nil
		}
	}
	return false, nil
}

func (p *PublishPipeline) enqueuePublishGate(
	ctx context.Context,
	q *gate.Queue,
	req PublishRequest,
	intent domain.PublishIntent,
	intentDigest string,
	mode domain.RunMode,
	channel string,
	budget *domain.PacingBudget,
	excludeResID, excludeIntentDigest string,
) (domain.Gate, error) {
	reason := strings.TrimSpace(req.GateReason)
	if reason == "" {
		reason = "governance approval required before publish"
	}
	return q.Enqueue(ctx, gate.EnqueueRequest{
		RunID:    intent.RunID,
		Kind:     req.GateKind,
		Assignee: req.Assignee,
		Channel:  channel,
		Reason:   reason,
		Metadata: map[string]string{
			"action":           string(domain.GateActionPublish),
			"intent_digest":    intentDigest,
			"patch_sha256":     intent.PatchSHA256,
			"base_commit":      intent.BaseCommit,
			"publisher":        intent.Publisher,
			"canonical_target": intent.CanonicalTarget,
			"head_branch":      intent.HeadBranch,
			"base_branch":      intent.BaseBranch,
			"draft":            strconv.FormatBool(intent.Draft),
			"policy_digest":    intent.PolicyDigest,
		},
		Mode:                 mode,
		PacingBudget:         budget,
		ExcludeReservationID: excludeResID,
		ExcludeIntentDigest:  excludeIntentDigest,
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

func readMirrorGitConfig(mirrorDir string) ([]byte, bool, error) {
	cleanMirrorDir := filepath.Clean(mirrorDir)
	minfo, merr := os.Lstat(cleanMirrorDir)
	if merr != nil {
		return nil, false, security.SymlinkBlockedError("unreadable_workspace")
	}
	if minfo.Mode()&os.ModeSymlink != 0 || !minfo.IsDir() {
		return nil, false, security.SymlinkBlockedError("workspace_root_symlink")
	}
	gitEntry := filepath.Join(cleanMirrorDir, ".git")
	ginfo, gerr := os.Lstat(gitEntry)
	if gerr != nil {
		if errors.Is(gerr, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, security.PathDeniedError("cannot inspect mirror .git directory")
	}
	if ginfo.Mode()&os.ModeSymlink != 0 || !ginfo.IsDir() {
		return nil, false, security.SymlinkBlockedError("mirror_git_not_regular_dir")
	}
	cfgPath := filepath.Join(gitEntry, "config")
	cinfo, cerr := os.Lstat(cfgPath)
	if cerr != nil {
		if errors.Is(cerr, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, security.PathDeniedError("cannot inspect mirror .git/config")
	}
	if cinfo.Mode()&os.ModeSymlink != 0 || !cinfo.Mode().IsRegular() {
		return nil, false, security.SymlinkBlockedError("mirror_git_config_symlink")
	}
	data, err := os.ReadFile(cfgPath) //nolint:gosec // reads verified mirror .git/config to detect verify tampering (2026-12-13)
	if err != nil {
		return nil, false, security.PathDeniedError("cannot read mirror .git/config")
	}
	return data, true, nil
}

func verifyMirrorGitConfigUnchanged(mirrorDir string, orig []byte, wasPresent bool) error {
	cur, isPresent, err := readMirrorGitConfig(mirrorDir)
	if err != nil {
		return err
	}
	if isPresent != wasPresent || (wasPresent && !bytes.Equal(cur, orig)) {
		return security.GateBlockedError("mirror .git/config changed unexpectedly during verify")
	}
	return nil
}
