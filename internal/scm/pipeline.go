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
	VerifyRunner        string
	VerifyRunnerCmd     []string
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
	PublicationID  string                  `json:"publication_id,omitempty"`
	State          domain.PublicationState `json:"state,omitempty"`
	RunID          string                  `json:"run_id"`
	Mode           domain.RunMode          `json:"mode"`
	Publisher      string                  `json:"publisher"`
	BaseCommit     string                  `json:"base_commit,omitempty"`
	IntentDigest   string                  `json:"intent_digest,omitempty"`
	Files          []string                `json:"files"`
	Branch         string                  `json:"branch"`
	CommitSHA      string                  `json:"commit_sha"`
	PR             PRResult                `json:"pr"`
	Verified       bool                    `json:"verified"`
	VerifyEvidence domain.VerifyEvidence   `json:"verify_evidence,omitempty"`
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
		if werr := evaluatePublishWindows(now, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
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

	baseCommit, err := headCommitSHA(ctx, mirror.Dir)
	if err != nil {
		return PublishResult{}, err
	}

	// Always load trusted base-branch .oap.yaml from the unpatched mirror and compose
	// monotonically so caller flags or local edits can never weaken base-branch policy.
	baseCfg, foundBaseCfg, cfgErr := sandbox.LoadRepoConfig(mirror.Dir, backstop)
	if cfgErr != nil {
		p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
		return PublishResult{}, cfgErr
	}
	if foundBaseCfg {
		effectiveDenied := domain.MergeDeniedPaths(baseCfg.DeniedPaths, req.RepoConfig.DeniedPaths, req.DeniedPaths)
		scopeRep, err = evaluateMonotonicScope(patch, effectiveDenied, baseCfg.AllowedPaths, req.RepoConfig.AllowedPaths, req.AllowedPaths)
		if err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
		if mode == domain.RunModeChore {
			if werr := evaluatePublishWindows(now, baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow); werr != nil {
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, werr
			}
			budget = domain.TightenPacingBudget(baseCfg.PacingBudget, budget)
		}
	}

	// Verify commands are strictly additive: base-branch .oap.yaml verify always runs first.
	verifyCmds := domain.ComposeVerifyCommands(baseCfg.Verify, req.RepoConfig.Verify, req.VerifyCommand)
	for _, cmdStr := range verifyCmds {
		if err := backstop.Check([]byte(cmdStr)); err != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
	}

	// Phase-1 prepare configuration comes strictly from trusted base-branch .oap.yaml
	// (never from patched or caller-supplied setup scripts/Dockerfiles).
	verifyPrepCfg := domain.RepoConfig{
		Image:      strings.TrimSpace(baseCfg.Image),
		Dockerfile: strings.TrimSpace(baseCfg.Dockerfile),
		Setup:      append([]string(nil), baseCfg.Setup...),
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

	pushRemote := strings.TrimSpace(req.Remote)
	if pushRemote == "" {
		pushRemote = mirror.Remote
	}
	canonicalTarget := canonicalPublishTarget(effectiveRepo, pushRemote)

	effectiveDenied := domain.MergeDeniedPaths(baseCfg.DeniedPaths, req.RepoConfig.DeniedPaths, req.DeniedPaths)
	policyCanonical := domain.CanonicalPublishPolicyString(
		mode,
		[][]string{baseCfg.AllowedPaths, req.RepoConfig.AllowedPaths, req.AllowedPaths},
		effectiveDenied,
		verifyCmds,
		[]*domain.PublishWindow{baseCfg.PublishWindow, req.RepoConfig.PublishWindow, req.PublishWindow},
		budget,
	)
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
		Draft:           req.Draft,
		PolicyDigest:    policyDigest,
	}
	if err := intent.Validate(); err != nil {
		return PublishResult{}, security.InvalidInputError("invalid publish intent metadata")
	}
	intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
	intentDigest := hex.EncodeToString(intentSum[:])

	// Check for an existing durable Publication record keyed by intentDigest.
	existingPub, hasExistingPub, err := p.Store.GetPublicationByIntent(ctx, intentDigest)
	if err != nil {
		return PublishResult{}, err
	}
	if hasExistingPub && existingPub.State == domain.PublicationStatePublished {
		if existingPub.ReservationID != "" {
			_ = p.Store.FinalizePublishReservation(ctx, existingPub.ReservationID, true, now)
		}
		return publicationToResult(existingPub, scopeRep.Files), nil
	}

	hasActiveReservation := hasExistingPub && existingPub.ReservationID != "" &&
		(existingPub.State == domain.PublicationStateReserved ||
			existingPub.State == domain.PublicationStatePushPending ||
			existingPub.State == domain.PublicationStatePushed ||
			existingPub.State == domain.PublicationStatePRPending ||
			existingPub.State == domain.PublicationStateReconciliationRequired)
	isRecovering := hasExistingPub && (existingPub.State == domain.PublicationStatePushPending ||
		existingPub.State == domain.PublicationStatePushed ||
		existingPub.State == domain.PublicationStatePRPending ||
		existingPub.State == domain.PublicationStateReconciliationRequired)

	if !hasActiveReservation && mode == domain.RunModeChore && budget != nil {
		if _, perr := gate.CheckPacing(ctx, p.Store, *budget, req.Assignee, effectiveChannel, now); perr != nil {
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, perr
		}
	}

	if req.RequireApprovedGate || req.GateKind != "" {
		approved, gerr := p.hasApprovedGate(ctx, run.ID, req.GateKind, intentDigest)
		if gerr != nil {
			return PublishResult{}, gerr
		}
		if !approved {
			if req.GateKind != "" {
				q := gate.NewQueue(p.Store, backstop, func() time.Time { return now })
				if _, qerr := p.enqueuePublishGate(ctx, q, req, intent, intentDigest, mode, effectiveChannel, budget); qerr != nil {
					return PublishResult{}, qerr
				}
			}
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("run lacks an approved governance gate matching publish intent")
		}
	}

	var pub domain.Publication
	var reservationID string
	var commitTimestamp string
	if hasActiveReservation {
		pub = existingPub
		reservationID = pub.ReservationID
		commitTimestamp = pub.CommitTimestamp
	} else {
		pubID, idErr := newPublicationID()
		if idErr != nil {
			return PublishResult{}, idErr
		}
		if hasExistingPub && existingPub.ID != "" {
			pubID = existingPub.ID
		}
		commitTimestamp = now.UTC().Format(time.RFC3339)
		if hasExistingPub && existingPub.CommitTimestamp != "" {
			commitTimestamp = existingPub.CommitTimestamp
		}
		pub = domain.Publication{
			ID:              pubID,
			RunID:           run.ID,
			IntentDigest:    intentDigest,
			State:           domain.PublicationStatePrepared,
			Mode:            mode,
			Publisher:       p.Publisher.Name(),
			Channel:         effectiveChannel,
			Repo:            effectiveRepo,
			Remote:          pushRemote,
			HeadBranch:      branch,
			BaseBranch:      baseBranch,
			BaseCommit:      baseCommit,
			PatchSHA256:     patchSHA,
			CommitTimestamp: commitTimestamp,
			Title:           title,
			Body:            req.Body,
			Draft:           req.Draft,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := p.Store.UpsertPublication(ctx, pub); err != nil {
			return PublishResult{}, err
		}

		resID, rerr := newPublishReservationID()
		if rerr != nil {
			return PublishResult{}, rerr
		}
		if err := p.Store.ReservePublish(ctx, resID, run.ID, effectiveChannel, intentDigest, mode, budget, now); err != nil {
			p.markPublicationFailed(ctx, &pub, "pacing_budget_blocked", nowFn().UTC())
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}
		reservationID = resID
		pub.ReservationID = reservationID
		pub.State = domain.PublicationStateReserved
		pub.UpdatedAt = nowFn().UTC()
		if err := p.Store.UpsertPublication(ctx, pub); err != nil {
			_ = p.Store.FinalizePublishReservation(context.Background(), reservationID, false, nowFn().UTC())
			return PublishResult{}, err
		}
	}

	// Only release pacing reservation on pre-side-effect failure; once push_pending is
	// entered, the reservation stays held until reconciled or published.
	enteredExternalEffect := isRecovering
	publishCommitted := false
	defer func() {
		if !publishCommitted && !enteredExternalEffect && reservationID != "" {
			_ = p.Store.FinalizePublishReservation(context.Background(), reservationID, false, nowFn().UTC())
		}
	}()

	// Reconcile any prior ambiguous push/PR state before repeating external side effects.
	needPush := true
	needPR := true
	if isRecovering {
		reconciler, canReconcile := p.Publisher.(PublisherReconciler)
		switch pub.State {
		case domain.PublicationStatePushPending, domain.PublicationStateReconciliationRequired:
			if !canReconcile {
				pub.State = domain.PublicationStateReconciliationRequired
				pub.LastError = "publisher does not support automated reconciliation"
				pub.UpdatedAt = nowFn().UTC()
				_ = p.Store.UpsertPublication(ctx, pub)
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("publication requires manual reconciliation before retrying")
			}
			remoteState, ierr := reconciler.InspectBranch(ctx, PushBranchRequest{
				WorkDir:    mirror.Dir,
				Remote:     pushRemote,
				Branch:     branch,
				BaseBranch: baseBranch,
			})
			if ierr != nil {
				return PublishResult{}, ierr
			}
			switch {
			case remoteState.Exists && pub.ExpectedCommitSHA != "" && remoteState.CommitSHA == pub.ExpectedCommitSHA:
				pub.State = domain.PublicationStatePushed
				pub.CommitSHA = remoteState.CommitSHA
				pub.LastError = ""
				pub.UpdatedAt = nowFn().UTC()
				if err := p.Store.UpsertPublication(ctx, pub); err != nil {
					return PublishResult{}, err
				}
				needPush = false
			case remoteState.Exists:
				pub.State = domain.PublicationStateReconciliationRequired
				pub.LastError = "remote branch tip does not match expected commit"
				pub.UpdatedAt = nowFn().UTC()
				_ = p.Store.UpsertPublication(ctx, pub)
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("remote branch diverged from expected commit; manual reconciliation required")
			default:
				// Branch does not exist on remote yet; safe to reconstruct commit and push.
				needPush = true
			}
		case domain.PublicationStatePushed:
			needPush = false
		case domain.PublicationStatePRPending:
			if !canReconcile {
				pub.State = domain.PublicationStateReconciliationRequired
				pub.LastError = "publisher does not support automated PR reconciliation"
				pub.UpdatedAt = nowFn().UTC()
				_ = p.Store.UpsertPublication(ctx, pub)
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, security.GateBlockedError("publication requires manual reconciliation before retrying")
			}
			needPush = false
		case domain.PublicationStatePrepared,
			domain.PublicationStateReserved,
			domain.PublicationStatePublished,
			domain.PublicationStateFailed:
			// Pre-effect and terminal states are handled before entering recovery.
		}

		if !needPush && canReconcile {
			if foundPR, ok, ferr := reconciler.FindOpenPR(ctx, OpenPRRequest{
				Repo:       effectiveRepo,
				Remote:     pushRemote,
				HeadBranch: branch,
				BaseBranch: baseBranch,
				Title:      title,
				Body:       req.Body,
				Draft:      req.Draft,
			}); ferr != nil {
				return PublishResult{}, ferr
			} else if ok {
				pub.State = domain.PublicationStatePublished
				pub.PRID = foundPR.ID
				pub.PRNumber = foundPR.Number
				pub.PRURL = foundPR.URL
				pub.PRDraft = foundPR.Draft
				pub.LastError = ""
				pub.UpdatedAt = nowFn().UTC()
				if err := p.Store.UpsertPublication(ctx, pub); err != nil {
					return PublishResult{}, err
				}
				if reservationID != "" {
					if err := p.Store.FinalizePublishReservation(ctx, reservationID, true, nowFn().UTC()); err != nil {
						return PublishResult{}, err
					}
				}
				publishCommitted = true
				p.recordAudit(now, run.ID, effectiveRepo, branch, "allow", p.Publisher.Name())
				return publicationToResult(pub, scopeRep.Files), nil
			}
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
	if needPush {
		var expectedSHA string
		// Checkout feature branch, apply diff, verify tree, and commit deterministically
		// using the persisted CommitTimestamp BEFORE running verify or pushing so retries
		// produce the exact same Git commit SHA for safe remote reconciliation.
		if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "checkout", "-q", "-B", branch); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "mirror_checkout_failed", nowFn().UTC())
			return PublishResult{}, security.UpstreamFailedError("cannot prepare target branch in mirror")
		}
		if err := applyPatchClean(ctx, mirror.Dir, patch); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "patch_apply_failed", nowFn().UTC())
			return PublishResult{}, err
		}
		if err := security.VerifyWorkspaceNoSymlinkEscape(mirror.Dir); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "symlink_blocked", nowFn().UTC())
			return PublishResult{}, err
		}
		if err := sandbox.VerifyCleanWorkspaceTree(mirror.Dir); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "workspace_unclean", nowFn().UTC())
			return PublishResult{}, err
		}
		if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "add", "-A"); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "git_stage_failed", nowFn().UTC())
			return PublishResult{}, security.UpstreamFailedError("cannot stage patched files in mirror")
		}
		commitEnv := []string{
			"GIT_AUTHOR_NAME=oap",
			"GIT_AUTHOR_EMAIL=oap@local",
			"GIT_COMMITTER_NAME=oap",
			"GIT_COMMITTER_EMAIL=oap@local",
			"GIT_AUTHOR_DATE=" + commitTimestamp,
			"GIT_COMMITTER_DATE=" + commitTimestamp,
		}
		if _, err := runIsolatedGitCmd(ctx, mirror.Dir, commitEnv,
			"commit", "-q", "--no-verify", "-m", title,
		); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "git_commit_failed", nowFn().UTC())
			return PublishResult{}, security.UpstreamFailedError("cannot commit patched changes in mirror")
		}
		// Reject any .gitignore-induced verify-to-commit divergence before running verify or pushing.
		statusOut, serr := runIsolatedGitCmd(ctx, mirror.Dir, nil, "status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching")
		if serr != nil || len(bytes.TrimSpace(statusOut)) > 0 {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "gitignore_divergence", nowFn().UTC())
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.PathDeniedError("mirror working tree contains uncommitted or ignored patch artifacts")
		}
		expectedSHA, err = headCommitSHA(ctx, mirror.Dir)
		if err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "head_sha_failed", nowFn().UTC())
			return PublishResult{}, err
		}
		origGitCfg, origGitCfgPresent, cfgReadErr := readMirrorGitConfig(mirror.Dir)
		if cfgReadErr != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "git_config_unreadable", nowFn().UTC())
			return PublishResult{}, cfgReadErr
		}

		if len(verifyCmds) > 0 && !pub.Verified {
			evidence, err = sandbox.VerifyPatch(ctx, verifyRunner, sandbox.VerifyPatchSpec{
				RunID:       run.ID,
				BaseRepoDir: mirror.Dir,
				BaseCommit:  baseCommit,
				RepoConfig:  verifyPrepCfg,
				Patch:       patch,
				Commands:    verifyCmds,
				Timeout:     req.VerifyTimeout,
				Backstop:    backstop,
			})
			if err != nil {
				p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "verify_failed", nowFn().UTC())
				p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
				return PublishResult{}, err
			}
		}

		postVerifySHA, err := headCommitSHA(ctx, mirror.Dir)
		if err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "post_verify_sha_failed", nowFn().UTC())
			return PublishResult{}, err
		}
		if postVerifySHA != expectedSHA {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "mirror_head_changed", nowFn().UTC())
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("mirror HEAD commit changed unexpectedly during verify")
		}
		if err := verifyMirrorGitConfigUnchanged(mirror.Dir, origGitCfg, origGitCfgPresent); err != nil {
			p.markPublicationFailedIfPreEffect(ctx, &pub, enteredExternalEffect, "mirror_config_changed", nowFn().UTC())
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, err
		}

		// Persist push_pending with deterministic ExpectedCommitSHA BEFORE issuing PushBranch.
		pub.ExpectedCommitSHA = expectedSHA
		pub.Verified = evidence.Verified
		pub.VerifyEvidence = evidence
		pub.State = domain.PublicationStatePushPending
		pub.LastError = ""
		pub.UpdatedAt = nowFn().UTC()
		if err := p.Store.UpsertPublication(ctx, pub); err != nil {
			return PublishResult{}, err
		}
		enteredExternalEffect = true

		pushRes, err := p.Publisher.PushBranch(ctx, PushBranchRequest{
			WorkDir:       mirror.Dir,
			Remote:        pushRemote,
			Branch:        branch,
			BaseBranch:    baseBranch,
			CommitMessage: title,
		})
		if err != nil {
			pub.LastError = "push_branch_failed"
			pub.UpdatedAt = nowFn().UTC()
			_ = p.Store.UpsertPublication(ctx, pub)
			p.recordAudit(now, run.ID, effectiveRepo, branch, "error", p.Publisher.Name())
			return PublishResult{}, err
		}
		if strings.TrimSpace(pushRes.CommitSHA) != expectedSHA {
			pub.State = domain.PublicationStateReconciliationRequired
			pub.LastError = "pushed_sha_mismatch"
			pub.UpdatedAt = nowFn().UTC()
			_ = p.Store.UpsertPublication(ctx, pub)
			p.recordAudit(now, run.ID, effectiveRepo, branch, "deny", p.Publisher.Name())
			return PublishResult{}, security.GateBlockedError("pushed commit SHA does not match verified commit")
		}

		pub.CommitSHA = pushRes.CommitSHA
		pub.State = domain.PublicationStatePushed
		pub.LastError = ""
		pub.UpdatedAt = nowFn().UTC()
		if err := p.Store.UpsertPublication(ctx, pub); err != nil {
			return PublishResult{}, err
		}
	}

	var prRes PRResult
	if needPR {
		pub.State = domain.PublicationStatePRPending
		pub.LastError = ""
		pub.UpdatedAt = nowFn().UTC()
		if err := p.Store.UpsertPublication(ctx, pub); err != nil {
			return PublishResult{}, err
		}
		enteredExternalEffect = true

		prRes, err = p.Publisher.OpenPR(ctx, OpenPRRequest{
			Repo:       effectiveRepo,
			Remote:     pushRemote,
			HeadBranch: branch,
			BaseBranch: baseBranch,
			Title:      title,
			Body:       req.Body,
			Draft:      req.Draft,
		})
		if err != nil {
			pub.LastError = "open_pr_failed"
			pub.UpdatedAt = nowFn().UTC()
			_ = p.Store.UpsertPublication(ctx, pub)
			p.recordAudit(now, run.ID, effectiveRepo, branch, "error", p.Publisher.Name())
			return PublishResult{}, err
		}

		pub.PRID = prRes.ID
		pub.PRNumber = prRes.Number
		pub.PRURL = prRes.URL
		pub.PRDraft = prRes.Draft
		pub.State = domain.PublicationStatePublished
		pub.LastError = ""
		pub.UpdatedAt = nowFn().UTC()
		if err := p.Store.UpsertPublication(ctx, pub); err != nil {
			return PublishResult{}, err
		}
	}

	if reservationID != "" {
		if err := p.Store.FinalizePublishReservation(ctx, reservationID, true, nowFn().UTC()); err != nil {
			return PublishResult{}, err
		}
	}
	publishCommitted = true
	p.recordAudit(now, run.ID, effectiveRepo, branch, "allow", p.Publisher.Name())

	return publicationToResult(pub, scopeRep.Files), nil
}

func publicationToResult(pub domain.Publication, files []string) PublishResult {
	return PublishResult{
		PublicationID:  pub.ID,
		State:          pub.State,
		RunID:          pub.RunID,
		Mode:           pub.Mode,
		Publisher:      pub.Publisher,
		BaseCommit:     pub.BaseCommit,
		IntentDigest:   pub.IntentDigest,
		Files:          files,
		Branch:         pub.HeadBranch,
		CommitSHA:      pub.CommitSHA,
		PR:             PRResult{ID: pub.PRID, Number: pub.PRNumber, URL: pub.PRURL, Draft: pub.PRDraft, HeadBranch: pub.HeadBranch, BaseBranch: pub.BaseBranch},
		Verified:       pub.Verified,
		VerifyEvidence: pub.VerifyEvidence,
	}
}

func (p *PublishPipeline) markPublicationFailed(ctx context.Context, pub *domain.Publication, reason string, at time.Time) {
	if pub == nil || pub.ID == "" {
		return
	}
	pub.State = domain.PublicationStateFailed
	pub.LastError = reason
	pub.UpdatedAt = at
	_ = p.Store.UpsertPublication(ctx, *pub)
}

func (p *PublishPipeline) markPublicationFailedIfPreEffect(ctx context.Context, pub *domain.Publication, enteredExternalEffect bool, reason string, at time.Time) {
	if enteredExternalEffect {
		return
	}
	p.markPublicationFailed(ctx, pub, reason, at)
}

func newPublicationID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", security.InvalidInputError("cannot generate publication identifier")
	}
	return "pub-" + hex.EncodeToString(raw[:]), nil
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

func canonicalPublishTarget(repo, remote string) string {
	r := strings.TrimSpace(remote)
	if r != "" {
		if !strings.Contains(r, "://") && !strings.Contains(r, "@") {
			if abs, err := filepath.Abs(r); err == nil {
				return filepath.Clean(abs)
			}
		}
		return r
	}
	return strings.TrimSpace(repo)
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
