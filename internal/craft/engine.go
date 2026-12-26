package craft

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const (
	defaultMaxRepairTurns = 3
	maxReviewRounds       = 2
	maxReviewDiffBytes    = 32 * 1024
)

// Engine coordinates persistent tree-structured Craft sessions, offline verify-and-repair,
// deterministic lifecycle hooks, curated /handoff, and bounded cross-family review.
type Engine struct {
	Store             store.Store
	Harnesses         *harness.CraftRegistry
	Router            *routing.Router
	VerifyRunner      sandbox.Runner
	SandboxRunner     sandbox.Runner
	StateDir          string
	Backstop          *security.SecretBackstop
	Canary            *security.Canary
	Hooks             HookConfig
	EventSink         func(domain.Event)
	Now               func() time.Time
	MaxParallelChecks int
	CheckTimeout      time.Duration
	AllowedMCPServers []string
	MCPProxy          *proxy.MCPProxy
	// MCPUnenforceable is true when MCP servers are configured on an out-of-process
	// proxy subprocess (for example SELinux spc_t) without an in-process MCP broker.
	MCPUnenforceable bool
	UserSkillsDir    string

	eventMu sync.Mutex
}

// StartRequest configures starting a new Craft session.
type StartRequest struct {
	SessionID       string
	RepoDir         string
	Goal            string
	Mode            domain.CraftTrustMode
	Role            string
	ReviewRole      string
	HarnessName     string
	Profile         domain.NativeProfile
	Provider        string
	ConfigPath      string
	HarnessCommand  []string
	HarnessEnv      []string
	Model           string
	BillingSource   string
	VerifyCommand   string
	SkipVerify      bool
	MaxRepairTurns  int
	VerifyTimeout   time.Duration
	ReviewHarness   string
	ReviewCommand   []string
	ReviewEnv       []string
	ReviewModel     string
	ProxySocket     string
	ShimBinary      string
	Placeholder     string
	OnPermission    harness.PermissionMediator
	PermissionMode  string
	InteractionMode domain.InteractionMode
	Effort          string
	PinnedSkills    []string
}

// ResumeRequest configures continuing an existing persistent Craft session.
type ResumeRequest struct {
	SessionID       string
	Prompt          string
	HarnessName     string
	Profile         domain.NativeProfile
	Provider        string
	ConfigPath      string
	HarnessCommand  []string
	HarnessEnv      []string
	Model           string
	VerifyCommand   string
	SkipVerify      bool
	MaxRepairTurns  int
	VerifyTimeout   time.Duration
	ReviewHarness   string
	ReviewCommand   []string
	ReviewEnv       []string
	ReviewModel     string
	ProxySocket     string
	ShimBinary      string
	Placeholder     string
	OnPermission    harness.PermissionMediator
	PermissionMode  string
	InteractionMode domain.InteractionMode
	Effort          string
	PinnedSkills    []string
}

// HandoffRequest configures distilling a Craft session into a curated fresh session.
type HandoffRequest struct {
	SourceSessionID string
	Goal            string
	TargetHarness   string
	TargetModel     string
	TargetMode      domain.CraftTrustMode
	BillingSource   string
}

// ReviewSummary summarizes the bounded cross-family read-only review loop.
type ReviewSummary struct {
	Harness         string                  `json:"harness,omitempty"`
	Model           string                  `json:"model,omitempty"`
	Rounds          int                     `json:"rounds"`
	Clean           bool                    `json:"clean"`
	Findings        []string                `json:"findings,omitempty"`
	RoutingDecision *domain.RoutingDecision `json:"routing_decision,omitempty"`
}

// RunOutcome summarizes the result of a Craft Start or Resume invocation.
type RunOutcome struct {
	Session             domain.CraftSession      `json:"session"`
	TrustHeader         string                   `json:"trust_header"`
	InteractionMode     domain.InteractionMode   `json:"interaction_mode,omitempty"`
	Effort              string                   `json:"effort,omitempty"`
	VerifyCommand       string                   `json:"verify_command,omitempty"`
	VerifyStatus        domain.CraftVerifyStatus `json:"verify_status"`
	TurnsExecuted       int                      `json:"turns_executed"`
	RepairTurns         int                      `json:"repair_turns"`
	DiffSHA256          string                   `json:"diff_sha256,omitempty"`
	DiffBytes           int                      `json:"diff_bytes"`
	StagnationFP        string                   `json:"stagnation_fp,omitempty"`
	HookBlocked         bool                     `json:"hook_blocked,omitempty"`
	HookReason          string                   `json:"hook_reason,omitempty"`
	Review              *ReviewSummary           `json:"review,omitempty"`
	CheckResults        []CheckOutcome           `json:"check_results,omitempty"`
	EffectiveMCPServers []string                 `json:"effective_mcp_servers,omitempty"`
	Checkpoints         []domain.CraftCheckpoint `json:"checkpoints,omitempty"`
}

// HandoffOutcome summarizes a newly created curated /handoff session.
type HandoffOutcome struct {
	SourceSessionID string                   `json:"source_session_id"`
	SourceEntryID   string                   `json:"source_entry_id,omitempty"`
	Session         domain.CraftSession      `json:"session"`
	HandoffEntry    domain.CraftEntry        `json:"handoff_entry"`
	ChangedFiles    []string                 `json:"changed_files,omitempty"`
	DiffSHA256      string                   `json:"diff_sha256,omitempty"`
	DiffBytes       int                      `json:"diff_bytes"`
	VerifyStatus    domain.CraftVerifyStatus `json:"verify_status"`
}

func (e *Engine) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) backstop() *security.SecretBackstop {
	if e != nil && e.Backstop != nil {
		return e.Backstop
	}
	return security.NewSecretBackstop()
}

func (e *Engine) registry() *harness.CraftRegistry {
	if e != nil && e.Harnesses != nil {
		return e.Harnesses
	}
	var st store.Store
	if e != nil {
		st = e.Store
	}
	return DefaultRegistry(st)
}

func (e *Engine) effectiveRouter() (*routing.Router, error) {
	if e != nil && e.Router != nil {
		return e.Router, nil
	}
	reg := e.registry()
	avail := routing.NewAvailabilityChecker(nil, func(ctx context.Context, name string) bool {
		h, ok := reg.Get(name)
		if !ok {
			return false
		}
		info, derr := h.Detect(ctx)
		return derr == nil && info.Available
	})
	var st store.Store
	if e != nil {
		st = e.Store
	}
	return routing.NewRouter(domain.DefaultRoleRoutingPolicy(), st, nil, avail)
}

func (e *Engine) verifyRunner() sandbox.Runner {
	if e != nil && e.VerifyRunner != nil {
		return e.VerifyRunner
	}
	return &sandbox.DirectRunner{DisableSignalForwarding: true}
}

func (e *Engine) emitEvent(ev domain.Event) {
	if e == nil || e.EventSink == nil {
		return
	}
	e.eventMu.Lock()
	defer e.eventMu.Unlock()
	e.EventSink(ev)
}

// NewSessionID allocates a fresh validated Craft session identifier so callers
// (such as SELinux subprocess proxies) can bind to the session before Engine.Start.
func NewSessionID() (string, error) {
	return newCraftID("craft")
}

func newCraftID(prefix string) (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", security.InvalidInputError("cannot generate craft identifier")
	}
	return prefix + "-" + hex.EncodeToString(b[:]), nil
}

func (e *Engine) workRootForSession(sessionID string) string {
	if strings.TrimSpace(e.StateDir) != "" {
		return filepath.Join(e.StateDir, "craft", sessionID)
	}
	return filepath.Join(os.TempDir(), "oap-craft", sessionID)
}

func snapshotRootFromWorktree(worktreePath string) string {
	trimmed := strings.TrimSpace(worktreePath)
	if trimmed == "" {
		return ""
	}
	if filepath.Base(trimmed) == "work" {
		return filepath.Dir(trimmed)
	}
	return trimmed
}

// latestBranchCheckpoint finds the newest non-blocked checkpoint whose EntryID lies on
// leafEntryID's active ancestor chain so abandoned/rewound branches and blocked diffs
// never leak into Resume, Fork, Rewind, Handoff, or RunPrePublish.
func (e *Engine) latestBranchCheckpoint(ctx context.Context, sessionID, leafEntryID string) (domain.CraftCheckpoint, bool, error) {
	if strings.TrimSpace(leafEntryID) == "" {
		return domain.CraftCheckpoint{}, false, nil
	}
	rawEntries, err := e.Store.ListCraftEntries(ctx, sessionID)
	if err != nil {
		return domain.CraftCheckpoint{}, false, err
	}
	byID := make(map[string]domain.CraftEntry, len(rawEntries))
	for _, entry := range rawEntries {
		byID[entry.ID] = entry
	}
	ancestors := make(map[string]bool, len(rawEntries))
	cur := leafEntryID
	for cur != "" {
		if ancestors[cur] {
			return domain.CraftCheckpoint{}, false, security.InvalidInputError("craft entry parent chain contains a cycle")
		}
		entry, ok := byID[cur]
		if !ok {
			return domain.CraftCheckpoint{}, false, security.InvalidInputError("craft entry not found in session")
		}
		ancestors[cur] = true
		cur = entry.ParentID
	}

	cps, err := e.Store.ListCraftCheckpoints(ctx, sessionID)
	if err != nil {
		return domain.CraftCheckpoint{}, false, err
	}
	for _, cp := range cps {
		if ancestors[cp.EntryID] && cp.VerifyStatus != domain.CraftVerifyBlocked {
			return cp, true, nil
		}
	}
	return domain.CraftCheckpoint{}, false, nil
}

// Start creates a new persistent tree-structured Craft session, runs the closed-loop
// offline verify-and-repair loop, enforces deterministic exit-2 hooks, and optionally
// executes a bounded cross-family read-only review loop.
func (e *Engine) Start(ctx context.Context, req StartRequest) (RunOutcome, error) {
	if e == nil || e.Store == nil {
		return RunOutcome{}, security.InvalidInputError("craft engine requires initialized store")
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return RunOutcome{}, security.InvalidInputError("craft goal must not be empty")
	}
	backstop := e.backstop()
	if e.Canary != nil {
		if err := e.Canary.Scan([]byte(goal)); err != nil {
			return RunOutcome{}, err
		}
	}
	if err := backstop.Check([]byte(goal)); err != nil {
		return RunOutcome{}, err
	}

	mode := req.Mode
	if mode == "" {
		mode = domain.CraftTrustModeNativeLocal
	}
	if !mode.Valid() {
		return RunOutcome{}, security.InvalidInputError("invalid craft trust mode")
	}

	if req.Profile != "" && !req.Profile.Valid() {
		return RunOutcome{}, security.InvalidInputError("invalid native profile")
	}
	pinnedSkills, err := validatePinnedSkillsInput(req.PinnedSkills, backstop, e.Canary)
	if err != nil {
		return RunOutcome{}, err
	}

	det, err := DetectRepo(ctx, req.RepoDir, backstop)
	if err != nil {
		return RunOutcome{}, err
	}

	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID, err = newCraftID("craft")
		if err != nil {
			return RunOutcome{}, err
		}
	} else if _, err := domain.NewCraftSessionID(sessionID); err != nil {
		return RunOutcome{}, security.InvalidInputError("invalid craft session id")
	}

	harnessName := strings.TrimSpace(req.HarnessName)
	modelName := strings.TrimSpace(req.Model)
	providerName := strings.TrimSpace(req.Provider)
	billing := strings.TrimSpace(req.BillingSource)
	reviewHarness := strings.TrimSpace(req.ReviewHarness)
	reviewModel := strings.TrimSpace(req.ReviewModel)
	reviewProvider := ""

	var (
		activeRouter   *routing.Router
		authorDecision *domain.RoutingDecision
		reviewDecision *domain.RoutingDecision
	)
	if strings.TrimSpace(req.Role) != "" || strings.TrimSpace(req.ReviewRole) != "" {
		activeRouter, err = e.effectiveRouter()
		if err != nil {
			return RunOutcome{}, err
		}
	}

	if strings.TrimSpace(req.Role) != "" {
		manualHarness := harnessName
		if strings.EqualFold(manualHarness, "auto") {
			manualHarness = ""
		}
		dec, rerr := activeRouter.Resolve(ctx, routing.ResolveRequest{
			Role:           req.Role,
			Mode:           domain.RunModeCraft,
			TrustMode:      mode,
			RunID:          sessionID,
			ManualHarness:  manualHarness,
			ManualModel:    modelName,
			ManualProvider: providerName,
		})
		if rerr != nil {
			return RunOutcome{}, rerr
		}
		defer func(cid string) {
			_ = activeRouter.ReleaseClaim(context.Background(), cid)
		}(dec.ClaimID)
		decCopy := dec
		authorDecision = &decCopy
		harnessName = dec.Selected.Harness
		if modelName == "" {
			modelName = dec.Selected.Model
		}
		if providerName == "" {
			providerName = dec.Selected.Provider
		}
		if billing == "" {
			billing = dec.Selected.BillingSource
		}
	}

	h, err := ResolveHarness(ctx, harnessName, e.registry())
	if err != nil {
		return RunOutcome{}, err
	}

	if strings.TrimSpace(req.ReviewRole) != "" {
		var authorFamily domain.ModelFamily
		if authorDecision != nil {
			authorFamily = authorDecision.Selected.EffectiveModelFamily()
		} else {
			authorFamily = domain.InferModelFamily(h.Name(), providerName, modelName)
		}
		revDec, rerr := activeRouter.Resolve(ctx, routing.ResolveRequest{
			Role:          req.ReviewRole,
			Mode:          domain.RunModeCraft,
			TrustMode:     mode,
			RunID:         sessionID,
			ExcludeFamily: authorFamily,
			ManualHarness: reviewHarness,
			ManualModel:   reviewModel,
		})
		if rerr != nil {
			return RunOutcome{}, rerr
		}
		defer func(cid string) {
			_ = activeRouter.ReleaseClaim(context.Background(), cid)
		}(revDec.ClaimID)
		revDecCopy := revDec
		reviewDecision = &revDecCopy
		reviewHarness = revDec.Selected.Harness
		if reviewModel == "" {
			reviewModel = revDec.Selected.Model
		}
		reviewProvider = revDec.Selected.Provider
	}

	if billing == "" {
		billing = mode.DefaultBillingSource()
	}

	workRoot := e.workRootForSession(sessionID)
	var (
		snap     *sandbox.Snapshot
		sbInst   *sandbox.Instance
		sbRunner sandbox.Runner
	)
	if mode == domain.CraftTrustModeVaultSandbox {
		sbRunner = e.SandboxRunner
		if sbRunner == nil {
			return RunOutcome{}, security.InvalidInputError("vault sandbox mode requires sandbox runner")
		}
		if strings.TrimSpace(req.ProxySocket) == "" {
			return RunOutcome{}, security.InvalidInputError("vault sandbox mode requires host proxy socket")
		}
		prepEnv, perr := sbRunner.Prepare(ctx, sandbox.SandboxSpec{
			RunID:            sessionID,
			RepoDir:          det.RepoRoot,
			BaseRef:          det.BaseCommit,
			RepoConfig:       det.RepoConfig,
			ProxySocketPath:  req.ProxySocket,
			ShimBinaryPath:   req.ShimBinary,
			PlaceholderToken: req.Placeholder,
			WorkRoot:         workRoot,
			Backstop:         backstop,
			Canary:           e.Canary,
		})
		if perr != nil {
			return RunOutcome{}, perr
		}
		sbInst, err = sbRunner.Start(ctx, prepEnv)
		if err != nil {
			return RunOutcome{}, err
		}
		snap = sbInst.Workspace
	} else {
		// Mode A (Native Local): isolated host-trusted snapshot; never touches proxy or OAuth files.
		snap, err = sandbox.CreateSnapshotAtCommit(ctx, sessionID, det.RepoRoot, det.BaseCommit, workRoot)
		if err != nil {
			return RunOutcome{}, err
		}
	}

	now := e.now()
	sess := domain.CraftSession{
		ID:              sessionID,
		RepoRoot:        det.RepoRoot,
		BaseCommit:      det.BaseCommit,
		Mode:            mode,
		Harness:         h.Name(),
		Model:           modelName,
		BillingSource:   billing,
		Status:          domain.CraftStatusActive,
		WorktreePath:    snap.WorkDir,
		RoutingDecision: authorDecision,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := e.Store.CreateCraftSession(ctx, sess); err != nil {
		if sbInst != nil && sbRunner != nil {
			_ = sbRunner.Destroy(context.Background(), sbInst)
		} else if snap != nil {
			_ = snap.Cleanup()
		}
		return RunOutcome{}, err
	}

	verifyCmd := strings.TrimSpace(req.VerifyCommand)
	if req.SkipVerify {
		verifyCmd = ""
	} else if verifyCmd == "" {
		verifyCmd = det.VerifyCommand
	}

	interactionMode := req.InteractionMode
	if interactionMode == "" {
		interactionMode = domain.InteractionModeBuild
	}
	if !interactionMode.Valid() {
		return RunOutcome{}, security.InvalidInputError("invalid craft interaction mode")
	}
	effort, err := domain.ParseEffortLevel(req.Effort)
	if err != nil {
		return RunOutcome{}, security.InvalidInputError("invalid craft effort level")
	}
	if len(pinnedSkills) > 0 {
		skillsCopy := append([]string(nil), pinnedSkills...)
		if _, terr := e.Store.UpdateSessionTriageFields(ctx, sess.ID, nil, &skillsCopy, e.now()); terr != nil {
			if sbInst != nil && sbRunner != nil {
				_ = sbRunner.Destroy(context.Background(), sbInst)
			} else if snap != nil {
				_ = snap.Cleanup()
			}
			return RunOutcome{}, terr
		}
	}

	return e.runCraftSession(ctx, sessionLoopParams{
		sess:            sess,
		repoCfg:         det.RepoConfig,
		snap:            snap,
		sbRunner:        sbRunner,
		sbInst:          sbInst,
		h:               h,
		profile:         req.Profile,
		provider:        providerName,
		configPath:      req.ConfigPath,
		proxySocket:     req.ProxySocket,
		shimBinary:      req.ShimBinary,
		placeholder:     req.Placeholder,
		prompt:          goal,
		harnessCommand:  req.HarnessCommand,
		harnessEnv:      req.HarnessEnv,
		verifyCmd:       verifyCmd,
		maxRepairTurns:  req.MaxRepairTurns,
		verifyTimeout:   req.VerifyTimeout,
		reviewRole:      strings.TrimSpace(req.ReviewRole),
		reviewHarness:   reviewHarness,
		reviewCommand:   req.ReviewCommand,
		reviewEnv:       req.ReviewEnv,
		reviewModel:     reviewModel,
		reviewProvider:  reviewProvider,
		reviewDecision:  reviewDecision,
		onPermission:    req.OnPermission,
		permissionMode:  req.PermissionMode,
		interactionMode: interactionMode,
		effort:          effort,
		pinnedSkills:    pinnedSkills,
		isInitialStart:  true,
	})
}

// Resume re-attaches to an existing Craft session (using its persisted snapshot or
// re-materializing its active branch's latest checkpoint patch onto a fresh snapshot)
// and runs a new turn.
func (e *Engine) Resume(ctx context.Context, req ResumeRequest) (RunOutcome, error) {
	if e == nil || e.Store == nil {
		return RunOutcome{}, security.InvalidInputError("craft engine requires initialized store")
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		return RunOutcome{}, security.InvalidInputError("resume prompt must not be empty")
	}
	backstop := e.backstop()
	if e.Canary != nil {
		if err := e.Canary.Scan([]byte(prompt)); err != nil {
			return RunOutcome{}, err
		}
	}
	if err := backstop.Check([]byte(prompt)); err != nil {
		return RunOutcome{}, err
	}

	if req.Profile != "" && !req.Profile.Valid() {
		return RunOutcome{}, security.InvalidInputError("invalid native profile")
	}
	reqPinnedSkills, err := validatePinnedSkillsInput(req.PinnedSkills, backstop, e.Canary)
	if err != nil {
		return RunOutcome{}, err
	}

	sess, found, err := e.Store.GetCraftSession(ctx, req.SessionID)
	if err != nil {
		return RunOutcome{}, err
	}
	if !found {
		return RunOutcome{}, security.InvalidInputError("craft session not found")
	}

	entries, err := e.Store.ListCraftEntries(ctx, sess.ID)
	if err != nil {
		return RunOutcome{}, err
	}
	ctrlCfg := resolveEffectiveSessionControl(entries, sess)

	harnessName := strings.TrimSpace(req.HarnessName)
	if harnessName == "" {
		harnessName = ctrlCfg.Harness
	}
	if harnessName == "" {
		harnessName = sess.Harness
	}
	h, err := ResolveHarness(ctx, harnessName, e.registry())
	if err != nil {
		return RunOutcome{}, err
	}
	switchedHarness := h.Name() != sess.Harness
	if switchedHarness {
		sess.Harness = h.Name()
		sess.NativeSessionID = ""
	}
	if strings.TrimSpace(req.Model) != "" {
		sess.Model = strings.TrimSpace(req.Model)
	} else if ctrlCfg.ModelSet {
		sess.Model = ctrlCfg.Model
	}
	persistControlMeta := false
	interactionMode := ctrlCfg.InteractionMode
	if req.InteractionMode != "" {
		if !req.InteractionMode.Valid() {
			return RunOutcome{}, security.InvalidInputError("invalid craft interaction mode")
		}
		if req.InteractionMode != interactionMode {
			persistControlMeta = true
		}
		interactionMode = req.InteractionMode
	}
	effort := ctrlCfg.Effort
	if strings.TrimSpace(req.Effort) != "" {
		parsedEff, eerr := domain.ParseEffortLevel(req.Effort)
		if eerr != nil {
			return RunOutcome{}, security.InvalidInputError("invalid craft effort level")
		}
		if parsedEff != effort {
			persistControlMeta = true
		}
		effort = parsedEff
	}

	repoCfg, _, err := sandbox.LoadRepoConfig(sess.RepoRoot, backstop)
	if err != nil {
		return RunOutcome{}, err
	}

	branchCP, hasBranchCP, err := e.latestBranchCheckpoint(ctx, sess.ID, sess.HeadEntryID)
	if err != nil {
		return RunOutcome{}, err
	}
	var latestPatch []byte
	if hasBranchCP {
		latestPatch = branchCP.Patch
	}

	var (
		snap        *sandbox.Snapshot
		createdSnap bool
		sbInst      *sandbox.Instance
		sbRunner    sandbox.Runner
	)
	if sess.Mode == domain.CraftTrustModeVaultSandbox {
		sbRunner = e.SandboxRunner
		if sbRunner == nil || strings.TrimSpace(req.ProxySocket) == "" {
			return RunOutcome{}, security.InvalidInputError("vault sandbox resume requires sandbox runner and host proxy socket")
		}
		prepEnv, perr := sbRunner.Prepare(ctx, sandbox.SandboxSpec{
			RunID:            sess.ID,
			RepoDir:          sess.RepoRoot,
			BaseRef:          sess.BaseCommit,
			RepoConfig:       repoCfg,
			ProxySocketPath:  req.ProxySocket,
			ShimBinaryPath:   req.ShimBinary,
			PlaceholderToken: req.Placeholder,
			Patch:            latestPatch,
			WorkRoot:         e.workRootForSession(sess.ID),
			Backstop:         backstop,
			Canary:           e.Canary,
		})
		if perr != nil {
			return RunOutcome{}, perr
		}
		sbInst, err = sbRunner.Start(ctx, prepEnv)
		if err != nil {
			return RunOutcome{}, err
		}
		snap = sbInst.Workspace
	} else {
		snapRoot := snapshotRootFromWorktree(sess.WorktreePath)
		if snapRoot != "" {
			snap, err = sandbox.OpenExistingSnapshot(snapRoot)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				// Fail closed on symlink/security/permission violations instead of recreating.
				return RunOutcome{}, err
			}
		}
		if snap == nil {
			snap, err = sandbox.CreateSnapshotAtCommit(ctx, sess.ID, sess.RepoRoot, sess.BaseCommit, e.workRootForSession(sess.ID))
			if err != nil {
				return RunOutcome{}, err
			}
			createdSnap = true
			if len(latestPatch) > 0 {
				if aerr := sandbox.ApplyPatchToSnapshot(ctx, snap, latestPatch); aerr != nil {
					_ = snap.Cleanup()
					return RunOutcome{}, aerr
				}
			}
		}
	}

	sess.WorktreePath = snap.WorkDir
	sess.Status = domain.CraftStatusActive
	sess.UpdatedAt = e.now()
	if err := e.Store.UpdateCraftSession(ctx, sess); err != nil {
		if sbInst != nil && sbRunner != nil {
			_ = sbRunner.Destroy(context.Background(), sbInst)
		} else if createdSnap && snap != nil {
			_ = snap.Cleanup()
		}
		return RunOutcome{}, err
	}

	verifyCmd := strings.TrimSpace(req.VerifyCommand)
	if req.SkipVerify {
		verifyCmd = ""
	} else if verifyCmd == "" {
		verifyCmd = strings.TrimSpace(repoCfg.Verify)
		if verifyCmd == "" {
			verifyCmd = DetectDefaultVerifyCommand(sess.RepoRoot)
		}
	}

	// If switching harness or resuming without a native session ID, prepend projected branch
	// context (respecting context_edit omissions/replacements) seamlessly.
	fullPrompt := prompt
	if sess.NativeSessionID == "" || switchedHarness {
		branch, berr := e.Store.GetCraftBranch(ctx, sess.ID, sess.HeadEntryID)
		if berr != nil {
			if sbInst != nil && sbRunner != nil {
				_ = sbRunner.Destroy(context.Background(), sbInst)
			}
			return RunOutcome{}, berr
		}
		if len(branch) > 0 {
			fullPrompt = formatBranchCarryContext(branch) + "\n\nNext instruction:\n" + prompt
		}
	}

	var pinnedSkills []string
	if len(reqPinnedSkills) > 0 {
		pinnedSkills = reqPinnedSkills
		skillsCopy := append([]string(nil), pinnedSkills...)
		if _, terr := e.Store.UpdateSessionTriageFields(ctx, sess.ID, nil, &skillsCopy, e.now()); terr != nil {
			if sbInst != nil && sbRunner != nil {
				_ = sbRunner.Destroy(context.Background(), sbInst)
			} else if createdSnap && snap != nil {
				_ = snap.Cleanup()
			}
			return RunOutcome{}, terr
		}
	} else if triage, tfound, terr := e.Store.GetSessionTriage(ctx, sess.ID); terr == nil && tfound {
		// Persisted triage state is authoritative once created (including explicit unpinning).
		pinnedSkills = mergePinnedSkillLists(triage.PinnedSkills)
	} else {
		pinnedSkills = extractPinnedSkillsFromEntries(entries)
	}

	return e.runCraftSession(ctx, sessionLoopParams{
		sess:               sess,
		repoCfg:            repoCfg,
		snap:               snap,
		sbRunner:           sbRunner,
		sbInst:             sbInst,
		h:                  h,
		profile:            req.Profile,
		provider:           req.Provider,
		configPath:         req.ConfigPath,
		proxySocket:        req.ProxySocket,
		shimBinary:         req.ShimBinary,
		placeholder:        req.Placeholder,
		prompt:             fullPrompt,
		userDisplay:        prompt,
		harnessCommand:     req.HarnessCommand,
		harnessEnv:         req.HarnessEnv,
		verifyCmd:          verifyCmd,
		maxRepairTurns:     req.MaxRepairTurns,
		verifyTimeout:      req.VerifyTimeout,
		reviewHarness:      req.ReviewHarness,
		reviewCommand:      req.ReviewCommand,
		reviewEnv:          req.ReviewEnv,
		reviewModel:        req.ReviewModel,
		onPermission:       req.OnPermission,
		permissionMode:     req.PermissionMode,
		interactionMode:    interactionMode,
		effort:             effort,
		pinnedSkills:       pinnedSkills,
		persistControlMeta: persistControlMeta,
	})
}

// Fork non-destructively branches sourceSessionID at atEntryID into a new CraftSession
// with its own isolated worktree snapshot copy and seeded branch checkpoint.
func (e *Engine) Fork(ctx context.Context, sourceSessionID, atEntryID string) (domain.CraftSession, error) {
	if e == nil || e.Store == nil {
		return domain.CraftSession{}, security.InvalidInputError("craft engine requires initialized store")
	}
	srcCP, hasCP, err := e.latestBranchCheckpoint(ctx, sourceSessionID, atEntryID)
	if err != nil {
		return domain.CraftSession{}, err
	}
	newID, err := newCraftID("craft")
	if err != nil {
		return domain.CraftSession{}, err
	}
	forked, err := e.Store.ForkCraftSession(ctx, sourceSessionID, atEntryID, newID, e.now())
	if err != nil {
		return domain.CraftSession{}, err
	}

	snap, err := sandbox.CreateSnapshotAtCommit(ctx, forked.ID, forked.RepoRoot, forked.BaseCommit, e.workRootForSession(forked.ID))
	if err != nil {
		return domain.CraftSession{}, err
	}
	cleanupSnap := true
	defer func() {
		if cleanupSnap {
			_ = snap.Cleanup()
		}
	}()

	if hasCP && len(srcCP.Patch) > 0 {
		if err := sandbox.ApplyPatchToSnapshot(ctx, snap, srcCP.Patch); err != nil {
			return domain.CraftSession{}, err
		}
		cpID, err := newCraftID("cp")
		if err != nil {
			return domain.CraftSession{}, err
		}
		if err := e.Store.SaveCraftCheckpoint(ctx, domain.CraftCheckpoint{
			ID:           cpID,
			SessionID:    forked.ID,
			EntryID:      atEntryID,
			BaseCommit:   forked.BaseCommit,
			DiffSHA256:   srcCP.DiffSHA256,
			DiffBytes:    srcCP.DiffBytes,
			Patch:        srcCP.Patch,
			VerifyStatus: srcCP.VerifyStatus,
			StagnationFP: srcCP.StagnationFP,
			CreatedAt:    e.now(),
		}); err != nil {
			return domain.CraftSession{}, err
		}
	}

	forked.WorktreePath = snap.WorkDir
	forked.UpdatedAt = e.now()
	if err := e.Store.UpdateCraftSession(ctx, forked); err != nil {
		return domain.CraftSession{}, err
	}
	cleanupSnap = false
	return forked, nil
}

// Rewind moves head_entry_id to toEntryID without deleting any existing entries,
// clears the stale post-rewind NativeSessionID, and re-materializes a clean snapshot
// matching the rewound branch checkpoint.
func (e *Engine) Rewind(ctx context.Context, sessionID, toEntryID string) (domain.CraftSession, error) {
	if e == nil || e.Store == nil {
		return domain.CraftSession{}, security.InvalidInputError("craft engine requires initialized store")
	}
	rewound, err := e.Store.RewindCraftSession(ctx, sessionID, toEntryID, e.now())
	if err != nil {
		return domain.CraftSession{}, err
	}
	branchCP, hasCP, err := e.latestBranchCheckpoint(ctx, rewound.ID, toEntryID)
	if err != nil {
		return domain.CraftSession{}, err
	}

	snap, err := sandbox.CreateSnapshotAtCommit(ctx, rewound.ID, rewound.RepoRoot, rewound.BaseCommit, e.workRootForSession(rewound.ID))
	if err != nil {
		return domain.CraftSession{}, err
	}
	cleanupSnap := true
	defer func() {
		if cleanupSnap {
			_ = snap.Cleanup()
		}
	}()

	if hasCP && len(branchCP.Patch) > 0 {
		if err := sandbox.ApplyPatchToSnapshot(ctx, snap, branchCP.Patch); err != nil {
			return domain.CraftSession{}, err
		}
	}

	rewound.NativeSessionID = ""
	rewound.WorktreePath = snap.WorkDir
	rewound.UpdatedAt = e.now()
	if err := e.Store.UpdateCraftSession(ctx, rewound); err != nil {
		return domain.CraftSession{}, err
	}
	cleanupSnap = false
	return rewound, nil
}

// Handoff distills a Craft session's goal, host-extracted verified diff, targeted changed
// files, projected branch context, and verification summary into a clean fresh Craft
// session (optionally switching harness or model family).
func (e *Engine) Handoff(ctx context.Context, req HandoffRequest) (HandoffOutcome, error) {
	if e == nil || e.Store == nil {
		return HandoffOutcome{}, security.InvalidInputError("craft engine requires initialized store")
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return HandoffOutcome{}, security.InvalidInputError("handoff goal must not be empty")
	}
	backstop := e.backstop()
	if e.Canary != nil {
		if err := e.Canary.Scan([]byte(goal)); err != nil {
			return HandoffOutcome{}, err
		}
	}
	if err := backstop.Check([]byte(goal)); err != nil {
		return HandoffOutcome{}, err
	}

	srcSess, found, err := e.Store.GetCraftSession(ctx, req.SourceSessionID)
	if err != nil {
		return HandoffOutcome{}, err
	}
	if !found {
		return HandoffOutcome{}, security.InvalidInputError("source craft session not found")
	}

	branch, err := e.Store.GetCraftBranch(ctx, srcSess.ID, srcSess.HeadEntryID)
	if err != nil {
		return HandoffOutcome{}, err
	}
	branchCP, hasCP, err := e.latestBranchCheckpoint(ctx, srcSess.ID, srcSess.HeadEntryID)
	if err != nil {
		return HandoffOutcome{}, err
	}

	var (
		patch        []byte
		diffSHA      string
		verifyStatus = domain.CraftVerifyPending
	)
	if hasCP {
		patch = branchCP.Patch
		diffSHA = branchCP.DiffSHA256
		verifyStatus = branchCP.VerifyStatus
	} else if snapRoot := snapshotRootFromWorktree(srcSess.WorktreePath); snapRoot != "" {
		srcSnap, serr := sandbox.OpenExistingSnapshot(snapRoot)
		if serr != nil {
			if !errors.Is(serr, os.ErrNotExist) {
				return HandoffOutcome{}, serr
			}
		} else {
			extracted, derr := sandbox.ExtractSnapshotDiff(ctx, srcSnap, backstop, e.Canary)
			if derr != nil {
				return HandoffOutcome{}, derr
			}
			patch = extracted
			sum := sha256.Sum256(patch)
			diffSHA = hex.EncodeToString(sum[:])
		}
	}

	var changedFiles []string
	if len(patch) > 0 {
		files, ferr := security.ExtractSafeDiffFiles(string(patch))
		if ferr != nil {
			return HandoffOutcome{}, ferr
		}
		changedFiles = files
	}

	targetHarness := strings.ToLower(strings.TrimSpace(req.TargetHarness))
	if targetHarness == "" {
		targetHarness = srcSess.Harness
	}
	if !domain.ValidCraftHarnessName(targetHarness) {
		return HandoffOutcome{}, security.InvalidInputError("unsupported handoff target harness")
	}
	targetMode := req.TargetMode
	if targetMode == "" {
		targetMode = srcSess.Mode
	}
	if !targetMode.Valid() {
		return HandoffOutcome{}, security.InvalidInputError("invalid handoff target mode")
	}
	targetModel := strings.TrimSpace(req.TargetModel)
	if targetModel == "" && targetHarness == srcSess.Harness {
		targetModel = srcSess.Model
	}
	billing := strings.TrimSpace(req.BillingSource)
	if billing == "" {
		billing = targetMode.DefaultBillingSource()
	}

	newID, err := newCraftID("craft")
	if err != nil {
		return HandoffOutcome{}, err
	}
	snap, err := sandbox.CreateSnapshotAtCommit(ctx, newID, srcSess.RepoRoot, srcSess.BaseCommit, e.workRootForSession(newID))
	if err != nil {
		return HandoffOutcome{}, err
	}
	cleanupSnap := true
	defer func() {
		if cleanupSnap {
			_ = snap.Cleanup()
		}
	}()

	if len(patch) > 0 {
		if err := sandbox.ApplyPatchToSnapshot(ctx, snap, patch); err != nil {
			return HandoffOutcome{}, err
		}
	}

	now := e.now()
	newSess := domain.CraftSession{
		ID:              newID,
		RepoRoot:        srcSess.RepoRoot,
		BaseCommit:      srcSess.BaseCommit,
		Mode:            targetMode,
		Harness:         targetHarness,
		Model:           targetModel,
		BillingSource:   billing,
		Status:          domain.CraftStatusActive,
		WorktreePath:    snap.WorkDir,
		SourceSessionID: srcSess.ID,
		SourceEntryID:   srcSess.HeadEntryID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := e.Store.CreateCraftSession(ctx, newSess); err != nil {
		return HandoffOutcome{}, err
	}

	handoffPayload, err := json.Marshal(map[string]any{
		"goal":              goal,
		"source_session_id": srcSess.ID,
		"source_entry_id":   srcSess.HeadEntryID,
		"base_commit":       srcSess.BaseCommit,
		"diff_sha256":       diffSHA,
		"diff_bytes":        len(patch),
		"changed_files":     changedFiles,
		"verify_status":     verifyStatus,
		"branch_summary":    formatBranchCarryContext(branch),
	})
	if err != nil {
		return HandoffOutcome{}, security.InvalidInputError("cannot encode handoff payload")
	}

	entryID, err := newCraftID("ent")
	if err != nil {
		return HandoffOutcome{}, err
	}
	entry, err := e.Store.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:          entryID,
		SessionID:   newSess.ID,
		Kind:        domain.CraftEntryHandoff,
		PayloadJSON: string(handoffPayload),
		CreatedAt:   now,
	})
	if err != nil {
		return HandoffOutcome{}, err
	}
	newSess.HeadEntryID = entry.ID

	if len(patch) > 0 {
		cpID, err := newCraftID("cp")
		if err != nil {
			return HandoffOutcome{}, err
		}
		if err := e.Store.SaveCraftCheckpoint(ctx, domain.CraftCheckpoint{
			ID:           cpID,
			SessionID:    newSess.ID,
			EntryID:      entry.ID,
			BaseCommit:   newSess.BaseCommit,
			DiffSHA256:   diffSHA,
			DiffBytes:    len(patch),
			Patch:        patch,
			VerifyStatus: verifyStatus,
			CreatedAt:    now,
		}); err != nil {
			return HandoffOutcome{}, err
		}
	}

	cleanupSnap = false
	return HandoffOutcome{
		SourceSessionID: srcSess.ID,
		SourceEntryID:   srcSess.HeadEntryID,
		Session:         newSess,
		HandoffEntry:    entry,
		ChangedFiles:    changedFiles,
		DiffSHA256:      diffSHA,
		DiffBytes:       len(patch),
		VerifyStatus:    verifyStatus,
	}, nil
}

// RunPrePublish evaluates configured PrePublish hooks against sessionID's active branch
// checkpoint and logs a hook_block entry fail-closed if blocked (e.g. exit 2 or security error).
func (e *Engine) RunPrePublish(ctx context.Context, sessionID string) (HookResult, error) {
	if e == nil || e.Store == nil {
		return HookResult{}, security.InvalidInputError("craft engine requires initialized store")
	}
	sess, found, err := e.Store.GetCraftSession(ctx, sessionID)
	if err != nil {
		return HookResult{}, err
	}
	if !found {
		return HookResult{}, security.InvalidInputError("craft session not found")
	}
	branchCP, hasCP, err := e.latestBranchCheckpoint(ctx, sess.ID, sess.HeadEntryID)
	if err != nil {
		return HookResult{}, err
	}
	var (
		diffSHA  string
		verifyOK bool
	)
	if hasCP {
		diffSHA = branchCP.DiffSHA256
		verifyOK = branchCP.VerifyStatus == domain.CraftVerifyPassed
	}
	res, hookErr := RunHooks(ctx, e.Hooks, HookInput{
		Event:      domain.CraftHookPrePublish,
		SessionID:  sess.ID,
		Mode:       sess.Mode,
		RepoRoot:   sess.RepoRoot,
		DiffSHA256: diffSHA,
		VerifyOK:   &verifyOK,
	}, e.backstop(), e.Canary)
	if hookErr != nil || !res.Allowed {
		var mu sync.Mutex
		blockErr := e.appendHookBlockEntry(ctx, &mu, &sess, domain.CraftHookPrePublish, res)
		sess.Status = domain.CraftStatusBlocked
		sess.UpdatedAt = e.now()
		updErr := e.Store.UpdateCraftSession(ctx, sess)
		if hookErr != nil {
			return res, hookErr
		}
		if blockErr != nil {
			return res, blockErr
		}
		if updErr != nil {
			return res, updErr
		}
	}
	return res, nil
}

type sessionLoopParams struct {
	sess               domain.CraftSession
	repoCfg            domain.RepoConfig
	snap               *sandbox.Snapshot
	sbRunner           sandbox.Runner
	sbInst             *sandbox.Instance
	h                  harness.CraftHarness
	profile            domain.NativeProfile
	provider           string
	configPath         string
	proxySocket        string
	shimBinary         string
	placeholder        string
	prompt             string
	userDisplay        string
	harnessCommand     []string
	harnessEnv         []string
	verifyCmd          string
	maxRepairTurns     int
	verifyTimeout      time.Duration
	reviewRole         string
	reviewHarness      string
	reviewCommand      []string
	reviewEnv          []string
	reviewModel        string
	reviewProvider     string
	reviewDecision     *domain.RoutingDecision
	onPermission       harness.PermissionMediator
	permissionMode     string
	interactionMode    domain.InteractionMode
	effort             string
	pinnedSkills       []string
	isInitialStart     bool
	persistControlMeta bool
}

type engineContextEditRecorder struct {
	engine *Engine
	sessMu *sync.Mutex
	sess   *domain.CraftSession
}

func (r *engineContextEditRecorder) RecordEntry(ctx context.Context, _ string, kind domain.CraftEntryKind, payloadJSON string) (string, error) {
	return r.engine.appendRawEntry(ctx, r.sessMu, r.sess, kind, payloadJSON, "")
}

func (r *engineContextEditRecorder) RecordContextEdit(ctx context.Context, _ string, op harness.ContextEditOp) (string, error) {
	body := map[string]string{
		"op":   op.Op,
		"text": op.Summary,
	}
	if op.ReplacementJSON != "" {
		body["replacement_json"] = op.ReplacementJSON
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", security.InvalidInputError("cannot encode context_edit payload")
	}
	return r.engine.appendRawEntry(ctx, r.sessMu, r.sess, domain.CraftEntryContextEdit, string(payload), op.EntryID)
}

func (r *engineContextEditRecorder) LoadBranch(ctx context.Context, sessionID string) ([]domain.CraftEntry, error) {
	return r.engine.Store.GetCraftBranch(ctx, sessionID, "")
}

func (e *Engine) runCraftSession(ctx context.Context, p sessionLoopParams) (RunOutcome, error) {
	backstop := e.backstop()
	var sessMu sync.Mutex
	sess := p.sess
	effectiveMode := p.interactionMode
	if !effectiveMode.Valid() {
		effectiveMode = domain.InteractionModeBuild
	}
	outcome := RunOutcome{
		Session:         sess,
		TrustHeader:     sess.Mode.HeaderLabel(),
		InteractionMode: effectiveMode,
		Effort:          p.effort,
		VerifyCommand:   p.verifyCmd,
		VerifyStatus:    domain.CraftVerifyPending,
	}

	if p.sbInst != nil && p.sbRunner != nil {
		defer func() {
			_ = p.sbRunner.Destroy(context.Background(), p.sbInst)
		}()
	}

	isNativeHarness := p.h.Name() == "native"
	if !isNativeHarness {
		userText := p.userDisplay
		if userText == "" {
			userText = p.prompt
		}
		userPayload := map[string]any{
			"text": userText,
		}
		if p.isInitialStart {
			userPayload["delivery"] = "initial"
			userPayload["interaction_mode"] = string(effectiveMode)
			if p.effort != "" {
				userPayload["effort"] = p.effort
			}
		}
		if err := e.appendJSONEntry(ctx, &sessMu, &sess, domain.CraftEntryUser, userPayload); err != nil {
			return outcome, err
		}
	} else if p.isInitialStart {
		metaPayload := map[string]any{
			"control_meta":     true,
			"interaction_mode": string(effectiveMode),
			"text":             "Session initialized",
		}
		if p.effort != "" {
			metaPayload["effort"] = p.effort
		}
		if err := e.appendJSONEntry(ctx, &sessMu, &sess, domain.CraftEntryReview, metaPayload); err != nil {
			return outcome, err
		}
	}
	if !p.isInitialStart && p.persistControlMeta {
		metaPayload := map[string]any{
			"control_meta":     true,
			"interaction_mode": string(effectiveMode),
			"text":             "Updated session control config",
		}
		if p.effort != "" {
			metaPayload["effort"] = p.effort
		}
		if err := e.appendJSONEntry(ctx, &sessMu, &sess, domain.CraftEntryReview, metaPayload); err != nil {
			return outcome, err
		}
	}

	var (
		hookMu         sync.Mutex
		preToolBlocked bool
		preToolReason  string
		preToolErr     error
		handleRef      harness.CraftSessionHandle
	)
	ctrlWatcher := e.startSessionControl(ctx, &sessMu, &sess, &hookMu, &handleRef)
	defer ctrlWatcher.Stop()

	mediator := func(mctx context.Context, req harness.PermissionRequest) (harness.PermissionDecision, error) {
		if blocked, dec := applyPlanModePermission(effectiveMode, req); blocked {
			return dec, nil
		}
		if len(e.Hooks.PreToolUse) > 0 {
			sessMu.Lock()
			sid := sess.ID
			smode := sess.Mode
			sroot := sess.RepoRoot
			sessMu.Unlock()

			hres, herr := RunHooks(ctrlWatcher.TurnContext(), e.Hooks, HookInput{
				Event:     domain.CraftHookPreToolUse,
				SessionID: sid,
				Mode:      smode,
				RepoRoot:  sroot,
				Tool:      req.Tool,
				Action:    req.Action,
				Command:   req.Command,
				Path:      req.Path,
			}, backstop, e.Canary)
			if ctrlWatcher.WasInterrupted() && !errors.Is(herr, security.ErrCanaryLeak) {
				return harness.PermissionDecision{Allow: false, Reason: "session interrupted by operator", Scope: "deny"}, context.Canceled
			}
			if herr != nil {
				hookMu.Lock()
				preToolBlocked = true
				preToolReason = hres.Reason
				if preToolErr == nil || errors.Is(herr, security.ErrCanaryLeak) {
					preToolErr = herr
				}
				href := handleRef
				hookMu.Unlock()
				if errors.Is(herr, security.ErrCanaryLeak) && href != nil {
					go func(h harness.CraftSessionHandle) {
						_ = h.Interrupt(mctx)
					}(href)
				}
				return harness.PermissionDecision{Allow: false, Reason: "pre-tool hook security error", Scope: "deny"}, herr
			}
			if !hres.Allowed {
				blockErr := e.appendHookBlockEntry(mctx, &sessMu, &sess, domain.CraftHookPreToolUse, hres)
				hookMu.Lock()
				preToolBlocked = true
				preToolReason = hres.Reason
				if blockErr != nil && preToolErr == nil {
					preToolErr = blockErr
				}
				hookMu.Unlock()
				return harness.PermissionDecision{Allow: false, Reason: hres.Reason, Scope: "deny"}, nil
			}
		}
		if p.onPermission != nil {
			return p.onPermission(mctx, req)
		}
		return harness.PermissionDecision{Allow: true, Scope: "once"}, nil
	}

	var ceRecorder harness.ContextEditRecorder
	if isNativeHarness {
		ceRecorder = &engineContextEditRecorder{engine: e, sessMu: &sessMu, sess: &sess}
	}

	if e.MCPProxy != nil {
		e.MCPProxy.SetSessionID(sess.ID)
	}

	handle, err := p.h.Open(ctx, harness.CraftOpenConfig{
		SessionID:          sess.ID,
		Mode:               sess.Mode,
		WorkDir:            p.snap.WorkDir,
		Model:              sess.Model,
		Profile:            p.profile,
		Provider:           p.provider,
		ProviderConfigPath: p.configPath,
		ProxySocket:        p.proxySocket,
		ShimBinary:         p.shimBinary,
		Placeholder:        p.placeholder,
		Command:            p.harnessCommand,
		Env:                withGuidanceEnv(withEffortEnv(p.harnessEnv, p.effort), sess.RepoRoot, p.pinnedSkills),
		ResumeSessionID:    sess.NativeSessionID,
		Runner:             p.sbRunner,
		Instance:           p.sbInst,
		Backstop:           backstop,
		Canary:             e.Canary,
		ReadOnly:           effectiveMode == domain.InteractionModePlan,
		OnPermission:       mediator,
		ContextEdits:       ceRecorder,
		PermissionMode:     p.permissionMode,
	})
	if err != nil {
		status := domain.CraftStatusFailed
		if isCraftSecurityErr(err) {
			status = domain.CraftStatusBlocked
		}
		return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, err)
	}
	hookMu.Lock()
	handleRef = handle
	hookMu.Unlock()

	var (
		verifyStateMu   sync.RWMutex
		curVerifyStatus = string(domain.CraftVerifyPending)
		lastDiffAdded   int
		lastDiffDeleted int
	)
	if ns, ok := handle.(*nativeagent.NativeSession); ok {
		ns.SetGuidanceContext(sess.RepoRoot, p.pinnedSkills, e.AllowedMCPServers, e.UserSkillsDir)
		if e.MCPProxy != nil {
			ns.SetMCPBroker(e.MCPProxy)
		}
		ns.SetMCPUnenforceable(e.MCPUnenforceable)
		ns.SetLiveTelemetryProviders(
			func(dctx context.Context) (int, int) {
				probeCtx, probeCancel := context.WithTimeout(dctx, 2*time.Second)
				defer probeCancel()
				snap := p.snap
				if snap == nil && p.sbInst != nil {
					snap = p.sbInst.Workspace
				}
				var (
					livePatch []byte
					derr      error
				)
				if snap != nil {
					// Read-only host-confined snapshot diff without quiescing/pausing Docker containers.
					livePatch, derr = sandbox.ExtractSnapshotDiff(probeCtx, snap, backstop, e.Canary)
				}
				verifyStateMu.Lock()
				defer verifyStateMu.Unlock()
				if derr == nil {
					lastDiffAdded, lastDiffDeleted = nativeagent.DiffStatFromPatch(livePatch)
				}
				return lastDiffAdded, lastDiffDeleted
			},
			func() string {
				verifyStateMu.RLock()
				defer verifyStateMu.RUnlock()
				return curVerifyStatus
			},
		)
	}

	var (
		evWG    sync.WaitGroup
		toolMu  sync.Mutex
		toolEvs []domain.Event
	)
	evWG.Add(1)
	go func() {
		defer evWG.Done()
		for ev := range handle.Events() {
			e.emitEvent(ev)
			if ev.Type == "tool.call" || ev.Type == "tool.result" {
				toolMu.Lock()
				toolEvs = append(toolEvs, ev)
				toolMu.Unlock()
			}
		}
	}()
	defer func() {
		hookMu.Lock()
		handleRef = nil
		hookMu.Unlock()
		ctrlWatcher.Stop()
		_ = handle.Close(context.Background())
		evWG.Wait()
	}()

	maxRepairs := p.maxRepairTurns
	if maxRepairs < 0 {
		maxRepairs = defaultMaxRepairTurns
	}

	currentPrompt := prependPlanModeContext(effectiveMode, p.prompt)
	currentRole := "user"
	seenFPs := make(map[string]bool)
	prevFailed := false
	prevDiffSHA := ""
	prevFP := ""
	reviewRoundsDone := 0
	prevReviewFindings := 0

	for turnIdx := 0; ; turnIdx++ {
		turnRes, turnErr := handle.RunTurn(ctrlWatcher.TurnContext(), harness.TurnInput{
			Prompt: currentPrompt,
			Role:   currentRole,
		})
		outcome.TurnsExecuted++

		if nid := handle.NativeSessionID(); nid != "" {
			sessMu.Lock()
			changed := nid != sess.NativeSessionID
			if changed {
				sess.NativeSessionID = nid
				sess.UpdatedAt = e.now()
			}
			snapSess := sess
			sessMu.Unlock()
			if changed {
				if uerr := e.Store.UpdateCraftSession(ctx, snapSess); uerr != nil {
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusFailed, uerr)
				}
			}
		}

		// Flush observed tool_call / tool_result events into immutable craft_entries
		// (native harness already persists them in real time via ContextEditRecorder).
		toolMu.Lock()
		flushed := append([]domain.Event(nil), toolEvs...)
		toolEvs = nil
		toolMu.Unlock()
		if !isNativeHarness {
			for _, tev := range flushed {
				kind := domain.CraftEntryToolCall
				if tev.Type == "tool.result" {
					kind = domain.CraftEntryToolResult
				}
				if aerr := e.appendJSONEntry(ctx, &sessMu, &sess, kind, map[string]any{
					"summary":  tev.Summary,
					"metadata": tev.Metadata,
				}); aerr != nil {
					status := domain.CraftStatusFailed
					if isCraftSecurityErr(aerr) {
						status = domain.CraftStatusBlocked
					}
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, aerr)
				}
			}
		}

		// Check if PreToolUse hook hard-blocked or triggered a security error during this turn.
		hookMu.Lock()
		wasPreBlocked := preToolBlocked
		preReason := preToolReason
		preErr := preToolErr
		hookMu.Unlock()
		if wasPreBlocked {
			outcome.HookBlocked = true
			outcome.HookReason = preReason
			outcome.VerifyStatus = domain.CraftVerifyBlocked
			retErr := preErr
			if retErr == nil {
				retErr = security.GateBlockedError("craft turn blocked by PreToolUse hook")
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, retErr)
		}

		if turnErr != nil || ctrlWatcher.WasInterrupted() {
			if turnErr == nil {
				turnErr = context.Canceled
			}
			status := domain.CraftStatusFailed
			if isCraftSecurityErr(turnErr) {
				status = domain.CraftStatusBlocked
			} else if ctrlWatcher.WasInterrupted() || errors.Is(turnErr, context.Canceled) {
				status = domain.CraftStatusCancelled
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, turnErr)
		}

		if !isNativeHarness {
			asstPayload := map[string]any{
				"text":        turnRes.AssistantText,
				"stop_reason": turnRes.StopReason,
				"tool_calls":  turnRes.ToolCalls,
				"is_error":    turnRes.IsError,
			}
			if !turnRes.Usage.IsEmpty() {
				asstPayload["usage"] = turnRes.Usage
			}
			if err := e.appendJSONEntry(ctx, &sessMu, &sess, domain.CraftEntryAssistant, asstPayload); err != nil {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, err)
			}
		}

		// Extract host-trusted diff (NEVER invoking host git against untrusted WorkDir/.git).
		var (
			patch   []byte
			diffErr error
		)
		if p.sbRunner != nil && p.sbInst != nil {
			patch, _, diffErr = sandbox.ExtractDiffAndCaptureVerifyIntegrity(context.Background(), p.sbRunner, p.sbInst, false)
		} else {
			patch, diffErr = sandbox.ExtractSnapshotDiff(context.Background(), p.snap, backstop, e.Canary)
		}
		if diffErr != nil {
			outcome.VerifyStatus = domain.CraftVerifyBlocked
			status := domain.CraftStatusFailed
			if isCraftSecurityErr(diffErr) {
				status = domain.CraftStatusBlocked
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, diffErr)
		}

		sum := sha256.Sum256(patch)
		diffSHA := hex.EncodeToString(sum[:])
		outcome.DiffSHA256 = diffSHA
		outcome.DiffBytes = len(patch)
		if ns, ok := handle.(*nativeagent.NativeSession); ok {
			outcome.EffectiveMCPServers = ns.EffectiveMCPServers()
			added, deleted := nativeagent.DiffStatFromPatch(patch)
			verifyStateMu.Lock()
			lastDiffAdded, lastDiffDeleted = added, deleted
			verifyStateMu.Unlock()
			ns.UpdateDiffStat(added, deleted)
		}

		if ctrlWatcher.WasInterrupted() {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
		}

		if p.verifyCmd == "" {
			outcome.VerifyStatus = domain.CraftVerifySkipped
			if cpErr := e.saveCheckpoint(ctx, &sessMu, &sess, diffSHA, patch, domain.CraftVerifySkipped, ""); cpErr != nil {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusFailed, cpErr)
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCompleted, nil)
		}

		// If diff did not change at all after a previously failed verify turn, halt immediately as stagnant.
		if prevFailed && diffSHA == prevDiffSHA {
			outcome.VerifyStatus = domain.CraftVerifyFailed
			outcome.StagnationFP = prevFP
			if cpErr := e.saveCheckpoint(ctx, &sessMu, &sess, diffSHA, patch, domain.CraftVerifyFailed, prevFP); cpErr != nil {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusFailed, cpErr)
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusStagnant, nil)
		}

		// Execute deterministic offline verification + post-verify workspace mutation guard.
		vOut, vErr := RunOfflineVerify(ctrlWatcher.TurnContext(), e.verifyRunner(), OfflineVerifySpec{
			SessionID:   sess.ID,
			BaseRepoDir: sess.RepoRoot,
			BaseCommit:  sess.BaseCommit,
			RepoConfig:  p.repoCfg,
			Patch:       patch,
			Command:     p.verifyCmd,
			Timeout:     p.verifyTimeout,
			WorkRoot:    filepath.Join(e.workRootForSession(sess.ID), "verify"),
			Backstop:    backstop,
			Canary:      e.Canary,
		})
		if vOut.Redacted {
			e.emitEvent(domain.Event{
				RunID:     sess.ID,
				Type:      "security.redacted",
				Timestamp: e.now(),
				Summary:   "verify output redacted: secret pattern detected",
			})
		}
		if ctrlWatcher.WasInterrupted() && !errors.Is(vErr, security.ErrCanaryLeak) {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
		}
		if vErr != nil {
			outcome.VerifyStatus = domain.CraftVerifyBlocked
			_ = e.appendJSONEntry(ctx, &sessMu, &sess, domain.CraftEntryVerify, map[string]any{
				"command":   p.verifyCmd,
				"runner":    vOut.Runner,
				"passed":    false,
				"blocked":   true,
				"exit_code": vOut.ExitCode,
				"summary":   vErr.Error(),
			})
			_ = e.saveCheckpoint(ctx, &sessMu, &sess, diffSHA, nil, domain.CraftVerifyBlocked, "")
			status := domain.CraftStatusBlocked
			if !isCraftSecurityErr(vErr) && !vOut.MutatedProtectedFiles {
				status = domain.CraftStatusFailed
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, vErr)
		}

		if aerr := e.appendJSONEntry(ctx, &sessMu, &sess, domain.CraftEntryVerify, map[string]any{
			"command":   p.verifyCmd,
			"runner":    vOut.Runner,
			"passed":    vOut.Passed,
			"exit_code": vOut.ExitCode,
			"output":    vOut.Output,
		}); aerr != nil {
			status := domain.CraftStatusFailed
			if isCraftSecurityErr(aerr) {
				status = domain.CraftStatusBlocked
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, aerr)
		}

		// Run deterministic PostVerify lifecycle hooks (exit 2 hard-blocks fail-closed!).
		verifyOK := vOut.Passed
		postHookRes, postHookErr := RunHooks(ctrlWatcher.TurnContext(), e.Hooks, HookInput{
			Event:      domain.CraftHookPostVerify,
			SessionID:  sess.ID,
			Mode:       sess.Mode,
			RepoRoot:   sess.RepoRoot,
			DiffSHA256: diffSHA,
			VerifyOK:   &verifyOK,
			Summary:    vOut.Output,
		}, backstop, e.Canary)
		if ctrlWatcher.WasInterrupted() && !errors.Is(postHookErr, security.ErrCanaryLeak) {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
		}
		if postHookErr != nil {
			outcome.VerifyStatus = domain.CraftVerifyBlocked
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, postHookErr)
		}
		if !postHookRes.Allowed {
			outcome.HookBlocked = true
			outcome.HookReason = postHookRes.Reason
			outcome.VerifyStatus = domain.CraftVerifyBlocked
			if berr := e.appendHookBlockEntry(ctx, &sessMu, &sess, domain.CraftHookPostVerify, postHookRes); berr != nil {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, berr)
			}
			if cpErr := e.saveCheckpoint(ctx, &sessMu, &sess, diffSHA, nil, domain.CraftVerifyBlocked, ""); cpErr != nil {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, cpErr)
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, security.GateBlockedError("craft turn blocked by PostVerify hook"))
		}

		if ns, ok := handle.(*nativeagent.NativeSession); ok {
			statusLabel := "failed"
			if vOut.Passed {
				statusLabel = "passed"
			}
			verifyStateMu.Lock()
			curVerifyStatus = statusLabel
			verifyStateMu.Unlock()
			ns.UpdateVerifyStatus(statusLabel)
		}

		if vOut.Passed {
			if ctrlWatcher.WasInterrupted() {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
			}
			outcome.VerifyStatus = domain.CraftVerifyPassed
			if cpErr := e.saveCheckpoint(ctx, &sessMu, &sess, diffSHA, patch, domain.CraftVerifyPassed, ""); cpErr != nil {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusFailed, cpErr)
			}

			// Run scoped .agents/checks/*.md parallel read-only cross-family review checks
			// whenever checks intersect changed files (cancelled immediately on operator interrupt).
			if !ctrlWatcher.WasInterrupted() {
				chkOutcomes, chkErr := e.runParallelChecks(ctrlWatcher.TurnContext(), &sessMu, &sess, p, patch)
				outcome.CheckResults = chkOutcomes
				if ctrlWatcher.WasInterrupted() && !errors.Is(chkErr, security.ErrCanaryLeak) {
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
				}
				if chkErr != nil {
					status := domain.CraftStatusFailed
					if isCraftSecurityErr(chkErr) || errors.Is(chkErr, security.ErrGateBlocked) {
						status = domain.CraftStatusBlocked
					}
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, chkErr)
				}
			}

			// Optional bounded cross-family read-only review loop (max 2 rounds).
			if strings.TrimSpace(p.reviewHarness) != "" {
				revRes, revErr := e.runReadOnlyReview(ctrlWatcher.TurnContext(), &sessMu, &sess, &hookMu, &handleRef, p, patch, vOut)
				if ctrlWatcher.WasInterrupted() && !errors.Is(revErr, security.ErrCanaryLeak) {
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
				}
				if revErr != nil {
					status := domain.CraftStatusFailed
					if isCraftSecurityErr(revErr) {
						status = domain.CraftStatusBlocked
					}
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, status, revErr)
				}
				reviewRoundsDone++
				outcome.Review = &ReviewSummary{
					Harness:         p.reviewHarness,
					Model:           p.reviewModel,
					Rounds:          reviewRoundsDone,
					Clean:           revRes.clean,
					Findings:        revRes.findings,
					RoutingDecision: p.reviewDecision,
				}
				if revRes.clean {
					if ctrlWatcher.WasInterrupted() {
						return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
					}
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCompleted, nil)
				}
				// Bound review loop: stop if max rounds reached OR findings did not decrease.
				if reviewRoundsDone >= maxReviewRounds || (prevReviewFindings > 0 && len(revRes.findings) >= prevReviewFindings) {
					return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusPaused, nil)
				}
				prevReviewFindings = len(revRes.findings)
				currentPrompt = "Independent read-only review found issues to fix before completion:\n- " + strings.Join(revRes.findings, "\n- ")
				currentRole = "review_feedback"
				continue
			}

			if ctrlWatcher.WasInterrupted() {
				return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCancelled, context.Canceled)
			}
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusCompleted, nil)
		}

		// Verify failed: compute deterministic stagnation fingerprint and halt if repeated.
		fp := ComputeStagnationFingerprint(diffSHA, vOut.Output)
		outcome.VerifyStatus = domain.CraftVerifyFailed
		outcome.StagnationFP = fp
		if cpErr := e.saveCheckpoint(ctx, &sessMu, &sess, diffSHA, patch, domain.CraftVerifyFailed, fp); cpErr != nil {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusFailed, cpErr)
		}

		if seenFPs[fp] {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusStagnant, nil)
		}
		seenFPs[fp] = true
		prevFailed = true
		prevDiffSHA = diffSHA
		prevFP = fp

		if outcome.RepairTurns >= maxRepairs {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusFailed, security.VerifyFailedError("craft verification failed after repair turns"))
		}

		feedback, redacted, ferr := FormatRepairFeedback(p.verifyCmd, vOut.ExitCode, vOut.Output, backstop, e.Canary)
		if ferr != nil {
			return e.finalizeOutcome(ctx, &sessMu, &sess, outcome, domain.CraftStatusBlocked, ferr)
		}
		if redacted {
			e.emitEvent(domain.Event{
				RunID:     sess.ID,
				Type:      "security.redacted",
				Timestamp: e.now(),
				Summary:   "repair feedback redacted: secret pattern detected",
			})
		}
		outcome.RepairTurns++
		currentPrompt = feedback
		currentRole = "verify_feedback"
	}
}

type singleReviewResult struct {
	clean    bool
	findings []string
	rawText  string
}

func (e *Engine) runReadOnlyReview(ctx context.Context, sessMu *sync.Mutex, sess *domain.CraftSession, hookMu *sync.Mutex, handleRef *harness.CraftSessionHandle, p sessionLoopParams, patch []byte, vOut VerifyOutcome) (singleReviewResult, error) {
	revH, err := ResolveHarness(ctx, p.reviewHarness, e.registry())
	if err != nil {
		return singleReviewResult{}, err
	}
	sessMu.Lock()
	sessionMode := sess.Mode
	sessionID := sess.ID
	repoRoot := sess.RepoRoot
	sessMu.Unlock()

	if sessionMode == domain.CraftTrustModeVaultSandbox && (p.sbRunner == nil || p.sbInst == nil) {
		return singleReviewResult{}, security.InvalidInputError("vault sandbox review requires sandbox runner and instance")
	}

	diffText := string(patch)
	if len(diffText) > maxReviewDiffBytes {
		diffText = diffText[:maxReviewDiffBytes] + "\n...[diff truncated]"
	}
	reviewPrompt := fmt.Sprintf(
		"Perform a strict read-only code review.\nGoal: %s\nVerification command (%s): PASSED\n\nHost-extracted diff:\n```diff\n%s\n```\n\nIf there are zero real defects, reply with 'VERDICT: CLEAN'. Otherwise list each concrete defect on its own line prefixed with 'FINDING: '.",
		p.prompt, vOut.Command, diffText,
	)

	revProvider, revModel := resolveReviewProviderAndModel(p.provider, p.reviewModel)
	if rp := strings.TrimSpace(p.reviewProvider); rp != "" {
		revProvider = rp
		if strings.TrimSpace(p.reviewModel) != "" {
			_, revModel = resolveReviewProviderAndModel(rp, p.reviewModel)
		}
	}
	revSess, err := revH.Open(ctx, harness.CraftOpenConfig{
		SessionID:          sessionID + "-rev",
		Mode:               sessionMode,
		WorkDir:            p.snap.WorkDir,
		Model:              revModel,
		Profile:            p.profile,
		Provider:           revProvider,
		ProviderConfigPath: p.configPath,
		ProxySocket:        p.proxySocket,
		ShimBinary:         p.shimBinary,
		Placeholder:        p.placeholder,
		Command:            p.reviewCommand,
		Env:                withGuidanceEnv(p.reviewEnv, repoRoot, nil),
		Runner:             p.sbRunner,
		Instance:           p.sbInst,
		Backstop:           e.backstop(),
		Canary:             e.Canary,
		ReadOnly:           true,
		OnPermission: func(_ context.Context, req harness.PermissionRequest) (harness.PermissionDecision, error) {
			if strings.EqualFold(strings.TrimSpace(req.Tool), "read") {
				return harness.PermissionDecision{Allow: true, Scope: "once"}, nil
			}
			return harness.PermissionDecision{Allow: false, Reason: "read-only reviewer denies mutations", Scope: "deny"}, nil
		},
	})
	if err != nil {
		return singleReviewResult{}, err
	}
	if ns, ok := revSess.(*nativeagent.NativeSession); ok {
		ns.SetGuidanceContext(repoRoot, nil, e.AllowedMCPServers, e.UserSkillsDir)
		// Do not attach the author's shared MCPProxy to read-only review sessions:
		// reviewers have no MCP tools, and refreshing without the author's pinned skills
		// would widen or overwrite the author session's skill MCP allowlist on the broker.
		ns.SetMCPUnenforceable(e.MCPUnenforceable)
	}
	hookMu.Lock()
	prevHandle := *handleRef
	*handleRef = revSess
	hookMu.Unlock()
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range revSess.Events() {
			e.emitEvent(ev)
		}
	}()
	defer func() {
		hookMu.Lock()
		*handleRef = prevHandle
		hookMu.Unlock()
		_ = revSess.Close(context.Background())
		<-evDone
	}()
	res, rerr := revSess.RunTurn(ctx, harness.TurnInput{
		Prompt: reviewPrompt,
		Role:   "review",
	})
	if rerr != nil {
		return singleReviewResult{}, rerr
	}
	if res.IsError {
		return singleReviewResult{}, security.VerifyFailedError("read-only reviewer turn failed")
	}

	findings, clean := parseReviewFindings(res.AssistantText)
	reviewPayload := map[string]any{
		"reviewer_harness": revH.Name(),
		"reviewer_model":   p.reviewModel,
		"clean":            clean,
		"findings":         findings,
		"summary":          res.AssistantText,
	}
	if p.reviewDecision != nil {
		reviewPayload["routing_decision"] = p.reviewDecision
	}
	if aerr := e.appendJSONEntry(ctx, sessMu, sess, domain.CraftEntryReview, reviewPayload); aerr != nil {
		return singleReviewResult{}, aerr
	}
	return singleReviewResult{
		clean:    clean,
		findings: findings,
		rawText:  res.AssistantText,
	}, nil
}

func resolveReviewProviderAndModel(primaryProvider, reviewModel string) (provider, model string) {
	prov := strings.ToLower(strings.TrimSpace(primaryProvider))
	mod := strings.TrimSpace(reviewModel)
	if mod == "" {
		return prov, ""
	}
	if prefix, rest, ok := strings.Cut(mod, "/"); ok && strings.TrimSpace(rest) != "" {
		switch strings.ToLower(strings.TrimSpace(prefix)) {
		case "anthropic", "openai", "gemini", "openai-compat":
			return strings.ToLower(strings.TrimSpace(prefix)), strings.TrimSpace(rest)
		}
	}
	inferred := ""
	low := strings.ToLower(mod)
	switch {
	case strings.HasPrefix(low, "claude"):
		inferred = "anthropic"
	case strings.HasPrefix(low, "gpt-"), strings.HasPrefix(low, "o3"), strings.HasPrefix(low, "o4"), strings.HasPrefix(low, "codex"):
		inferred = "openai"
	case strings.HasPrefix(low, "gemini"):
		inferred = "gemini"
	}
	if inferred != "" && (prov == "anthropic" || prov == "openai" || prov == "gemini") && prov != inferred {
		return "", mod
	}
	return prov, mod
}

func parseReviewFindings(text string) (findings []string, clean bool) {
	explicitClean := false
	for _, ln := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(ln)
		upper := strings.ToUpper(trimmed)
		if strings.HasPrefix(upper, "FINDING:") {
			item := strings.TrimSpace(trimmed[len("FINDING:"):])
			if item != "" {
				findings = append(findings, item)
			}
			continue
		}
		if upper == "VERDICT: CLEAN" || strings.HasPrefix(upper, "VERDICT: CLEAN ") || strings.HasPrefix(upper, "VERDICT: CLEAN.") {
			explicitClean = true
		}
	}
	if len(findings) == 0 && explicitClean {
		return nil, true
	}
	if len(findings) == 0 {
		trimmed := strings.TrimSpace(text)
		if trimmed == "" {
			return []string{"read-only reviewer returned empty output without explicit VERDICT: CLEAN"}, false
		}
		return []string{trimmed}, false
	}
	return findings, false
}

func (e *Engine) appendJSONEntry(ctx context.Context, sessMu *sync.Mutex, sess *domain.CraftSession, kind domain.CraftEntryKind, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return security.InvalidInputError("cannot encode craft entry payload")
	}
	_, err = e.appendRawEntry(ctx, sessMu, sess, kind, string(raw), "")
	return err
}

func (e *Engine) appendRawEntry(ctx context.Context, sessMu *sync.Mutex, sess *domain.CraftSession, kind domain.CraftEntryKind, payloadJSON, targetID string) (string, error) {
	raw := []byte(payloadJSON)
	if e.Canary != nil {
		if cerr := e.Canary.Scan(raw); cerr != nil {
			return "", cerr
		}
	}
	if e.backstop().HasSecret(raw) {
		raw = []byte(`{"redacted":true}`)
	}
	entryID, err := newCraftID("ent")
	if err != nil {
		return "", err
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	stored, err := e.Store.AppendCraftEntry(ctx, domain.CraftEntry{
		ID:                  entryID,
		SessionID:           sess.ID,
		ParentID:            sess.HeadEntryID,
		Kind:                kind,
		PayloadJSON:         string(raw),
		ContextEditTargetID: targetID,
		CreatedAt:           e.now(),
	})
	if err != nil {
		return "", err
	}
	sess.HeadEntryID = stored.ID
	sess.UpdatedAt = stored.CreatedAt
	return stored.ID, nil
}

func (e *Engine) appendHookBlockEntry(ctx context.Context, sessMu *sync.Mutex, sess *domain.CraftSession, ev domain.CraftHookEvent, res HookResult) error {
	return e.appendJSONEntry(ctx, sessMu, sess, domain.CraftEntryHookBlock, map[string]any{
		"event":     ev,
		"hook_name": res.HookName,
		"exit_code": res.ExitCode,
		"reason":    res.Reason,
	})
}

func (e *Engine) saveCheckpoint(ctx context.Context, sessMu *sync.Mutex, sess *domain.CraftSession, diffSHA string, patch []byte, status domain.CraftVerifyStatus, stagnationFP string) error {
	if err := e.appendJSONEntry(ctx, sessMu, sess, domain.CraftEntryCheckpoint, map[string]any{
		"diff_sha256":   diffSHA,
		"diff_bytes":    len(patch),
		"verify_status": status,
		"stagnation_fp": stagnationFP,
	}); err != nil {
		return err
	}
	cpID, err := newCraftID("cp")
	if err != nil {
		return err
	}
	sessMu.Lock()
	sessionID := sess.ID
	entryID := sess.HeadEntryID
	baseCommit := sess.BaseCommit
	sessMu.Unlock()
	return e.Store.SaveCraftCheckpoint(ctx, domain.CraftCheckpoint{
		ID:           cpID,
		SessionID:    sessionID,
		EntryID:      entryID,
		BaseCommit:   baseCommit,
		DiffSHA256:   diffSHA,
		DiffBytes:    len(patch),
		Patch:        patch,
		VerifyStatus: status,
		StagnationFP: stagnationFP,
		CreatedAt:    e.now(),
	})
}

func (e *Engine) finalizeOutcome(ctx context.Context, sessMu *sync.Mutex, sess *domain.CraftSession, out RunOutcome, status domain.CraftSessionStatus, retErr error) (RunOutcome, error) {
	sessMu.Lock()
	sess.Status = status
	sess.UpdatedAt = e.now()
	snapSess := *sess
	sessMu.Unlock()

	if uerr := e.Store.UpdateCraftSession(ctx, snapSess); uerr != nil && retErr == nil {
		retErr = uerr
	}
	out.Session = snapSess
	if cps, err := e.Store.ListCraftCheckpoints(ctx, snapSess.ID); err == nil {
		out.Checkpoints = cps
	}
	return out, retErr
}

func formatBranchCarryContext(branch []domain.CraftEntry) string {
	var b strings.Builder
	b.WriteString("Prior session context:\n")
	start := 0
	if len(branch) > 12 {
		start = len(branch) - 12
	}
	for _, entry := range branch[start:] {
		summary := entry.PayloadJSON
		if len(summary) > 512 {
			summary = summary[:512] + "..."
		}
		_, _ = fmt.Fprintf(&b, "- [%s] %s\n", entry.Kind, summary)
	}
	return strings.TrimSpace(b.String())
}
