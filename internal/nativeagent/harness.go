package nativeagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const (
	defaultMaxStepsPerTurn = 256
	maxStepsPerTurnLimit   = 1000
	maxEmptyReplyRetries   = 3
	maxMaxTokensCont       = 2
	maxOverflowCompactions = 2
	execAgentConnectWait   = 15 * time.Second
)

// Config configures the Host-Brain / Sandbox-Hands native reference harness.
type Config struct {
	Store                store.Store
	ProviderSpec         *ProviderSpec
	VisionProviderSpec   *ProviderSpec // optional fast vision-capable provider for view_media distillation
	ModelOverrides       map[string]ModelCapabilities
	ReasoningEffort      string
	LookupEnv            func(string) string
	HTTPClient           *http.Client
	ExecAgentSocketPath  string // optional pre-started standalone oap-execd socket
	MaxCmdTimeoutSeconds int
	SpillDir             string
	ImageBlobDir         string
	MCPSockPath          string
	MCPBaseURL           string
	MCPProxy             *proxy.MCPProxy
	// MCPUnenforceable marks sessions whose host config enables MCP servers on a
	// subprocess proxy without an in-process MCP broker, causing skill MCP narrowing
	// to fail closed instead of silently bypassing enforcement.
	MCPUnenforceable     bool
	ContextWindowTokens  int
	ReserveTokens        int
	MaxStepsPerTurn      int
	MaxTokensPerTurn     int64
	CacheKeepaliveEvery  time.Duration
	CacheKeepaliveHook   func(context.Context) error
	CacheFanout          *PromptCacheFanout
	CompactionSummarizer CompactionSummarizer
	DiffStatProvider     func(context.Context) (added int, deleted int)
	VerifyStatusProvider func() string
	ForceInProcessExecd  bool
	EnableTaskSubagents  bool
	TaskDepth            int
	LSPServers           []proxy.LSPServerConfig
	taskConcurrencySem   chan struct{}
	UserSkillsDir        string
	AllowedMCPServers    []string
	AllowCrossRepoMemory bool
}

// NativeHarness implements harness.CraftHarness for --harness native.
type NativeHarness struct {
	cfg Config
}

// NewCraftHarness constructs a CraftHarness registered under "native".
func NewCraftHarness(cfg Config) *NativeHarness {
	return &NativeHarness{cfg: cfg}
}

// Name returns "native".
func (h *NativeHarness) Name() string { return "native" }

// Detect reports that the Go-native host-brain harness is compiled directly into oap
// with zero external Node/Python CLI dependencies.
func (h *NativeHarness) Detect(_ context.Context) (harness.HarnessInfo, error) {
	exe, _ := os.Executable()
	return harness.HarnessInfo{
		Name:              h.Name(),
		Available:         true,
		BinaryPath:        exe,
		SupportsResume:    true,
		SupportsSteer:     true,
		SupportsInterrupt: true,
		Protocols:         []string{"native-host-brain", "oap-execd", "hashline-v2"},
	}, nil
}

// Open starts a Host-Brain / Sandbox-Hands native CraftSessionHandle.
func (h *NativeHarness) Open(ctx context.Context, cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
	return h.OpenNative(ctx, cfg)
}

// OpenNative returns the concrete *NativeSession (also satisfying harness.CraftSessionHandle)
// so callers can invoke mid-session SwitchModel, AppendImageView, or inspect transcript state.
func (h *NativeHarness) OpenNative(ctx context.Context, cfg harness.CraftOpenConfig) (*NativeSession, error) {
	if strings.TrimSpace(cfg.SessionID) == "" {
		return nil, security.InvalidInputError("native session id must not be empty")
	}
	if !cfg.Mode.Valid() {
		return nil, security.InvalidInputError("invalid craft trust mode")
	}
	if cfg.Mode == domain.CraftTrustModeVaultSandbox && (cfg.Runner == nil || cfg.Instance == nil) {
		return nil, security.InvalidInputError("vault sandbox mode requires sandbox runner and instance")
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	envMap, err := parseAndScanEnv(cfg.Env, backstop, cfg.Canary)
	if err != nil {
		return nil, err
	}

	lookupEnv := h.cfg.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	provName := firstNonEmpty(strings.TrimSpace(cfg.Provider), strings.TrimSpace(envMap["OAP_BENCH_PROVIDER"]))
	modelName := firstNonEmpty(strings.TrimSpace(cfg.Model), strings.TrimSpace(envMap["OAP_BENCH_MODEL"]))

	spec, err := h.resolveInitialSpec(provName, modelName, cfg.ProviderConfigPath, lookupEnv)
	if err != nil {
		return nil, err
	}
	provClient, err := NewProviderClient(spec, backstop, cfg.Canary)
	if err != nil {
		return nil, err
	}

	var visionClient *ProviderClient
	if h.cfg.VisionProviderSpec != nil {
		vSpec := *h.cfg.VisionProviderSpec
		if h.cfg.HTTPClient != nil && vSpec.HTTPClient == nil {
			vSpec.HTTPClient = h.cfg.HTTPClient
		}
		if vc, verr := NewProviderClient(vSpec, backstop, cfg.Canary); verr == nil {
			visionClient = vc
		}
	}

	requestedProfile := cfg.Profile
	if requestedProfile == "" && strings.TrimSpace(envMap["OAP_NATIVE_PROFILE"]) != "" {
		parsedProf, perr := domain.ParseNativeProfile(envMap["OAP_NATIVE_PROFILE"])
		if perr != nil {
			return nil, security.InvalidInputError("invalid OAP_NATIVE_PROFILE")
		}
		requestedProfile = parsedProf
	}
	activeProfile := ResolveProfile(requestedProfile, spec.Model, h.cfg.ModelOverrides)

	maxTimeoutS := h.cfg.MaxCmdTimeoutSeconds
	if cfg.MaxCmdTimeout > 0 {
		maxTimeoutS = int(cfg.MaxCmdTimeout / time.Second)
	}
	if maxTimeoutS <= 0 {
		maxTimeoutS = proxy.DefaultExecMaxCmdTimeoutSeconds
	}

	workDir := firstNonEmpty(strings.TrimSpace(cfg.WorkDir), instanceWorkDir(cfg.Instance))
	if workDir == "" {
		return nil, security.InvalidInputError("native harness requires non-empty workdir")
	}

	mcpSock := strings.TrimSpace(h.cfg.MCPSockPath)
	if mcpSock == "" && strings.TrimSpace(cfg.ProxySocket) != "" && envMap["OAP_NATIVE_ENABLE_MCP"] == "1" {
		mcpSock = strings.TrimSpace(cfg.ProxySocket)
	}
	mcpBaseURL := strings.TrimSpace(h.cfg.MCPBaseURL)
	hasMCP := mcpSock != "" || mcpBaseURL != ""

	launchSpec := execdLaunchSpec{
		mode:           cfg.Mode,
		workDir:        workDir,
		runner:         cfg.Runner,
		instance:       cfg.Instance,
		shimBinary:     cfg.ShimBinary,
		proxySocket:    cfg.ProxySocket,
		placeholder:    cfg.Placeholder,
		existingSocket: strings.TrimSpace(h.cfg.ExecAgentSocketPath),
		maxTimeoutS:    maxTimeoutS,
		spillDir:       h.cfg.SpillDir,
		mcpSockPath:    mcpSock,
		mcpBaseURL:     mcpBaseURL,
		backstop:       backstop,
		canary:         cfg.Canary,
		forceInProc:    h.cfg.ForceInProcessExecd,
	}
	execClient, stopExecd, err := launchSandboxExecd(ctx, launchSpec)
	if err != nil {
		return nil, err
	}

	var pricingEst *proxy.PricingEstimator
	if spec.PricingYAML != nil {
		pricingEst, _ = proxy.BuildPricingEstimator(spec.PricingYAML)
	}
	recorder := cfg.ContextEdits
	if recorder == nil && h.cfg.Store != nil {
		recorder = &storeContextEditRecorder{store: h.cfg.Store}
	}
	transcript := NewTranscript(cfg.SessionID, recorder, backstop, cfg.Canary)
	// Keep host-side SHA-256 image blob storage strictly separate from sandbox-writable SpillDir.
	if blobDir := strings.TrimSpace(h.cfg.ImageBlobDir); blobDir != "" {
		transcript.setImageBlobDir(blobDir)
	}
	if strings.TrimSpace(cfg.ResumeSessionID) != "" && recorder != nil {
		branch, berr := recorder.LoadBranch(ctx, cfg.SessionID)
		if berr != nil {
			_ = execClient.Close()
			stopExecd()
			return nil, berr
		}
		transcript.RehydrateFromBranch(branch)
	}

	sessCtx, sessCancel := context.WithCancel(context.Background())
	baseSess, managed := harness.NewManagedSession(harness.StartConfig{
		RunID: cfg.SessionID, Backstop: backstop, Canary: cfg.Canary,
	}, sessCancel)

	ctxWindow := h.cfg.ContextWindowTokens
	if ctxWindow <= 0 {
		ctxWindow = DefaultContextWindow(activeProfile, spec.Model, h.cfg.ModelOverrides)
	}
	reserveTok := h.cfg.ReserveTokens
	if reserveTok <= 0 {
		reserveTok = defaultAssistedReserveTokens
	}
	maxSteps := h.cfg.MaxStepsPerTurn
	if maxSteps <= 0 {
		maxSteps = defaultMaxStepsPerTurn
	}
	if maxSteps > maxStepsPerTurnLimit {
		maxSteps = maxStepsPerTurnLimit
	}

	meter := NewMeterState(cfg.SessionID, ctxWindow, pricingEst, func(ev domain.Event) { managed.Emit(ev) })
	meter.setModelOverrides(h.cfg.ModelOverrides)
	if h.cfg.CacheKeepaliveEvery > 0 && h.cfg.CacheKeepaliveHook != nil {
		meter.StartIdleKeepalive(h.cfg.CacheKeepaliveEvery, h.cfg.CacheKeepaliveHook)
	}

	fanout := h.cfg.CacheFanout
	if fanout == nil {
		fanout = DefaultPromptCacheFanout()
	}

	memoryRepo := strings.TrimSpace(envMap["OAP_REPO_ROOT"])
	if memoryRepo == "" && h.cfg.Store != nil {
		if sessRec, found, serr := h.cfg.Store.GetCraftSession(ctx, cfg.SessionID); serr == nil && found && strings.TrimSpace(sessRec.RepoRoot) != "" {
			memoryRepo = strings.TrimSpace(sessRec.RepoRoot)
		}
	}
	if memoryRepo == "" {
		memoryRepo = workDir
	}
	pinnedSkills := parsePinnedSkillsCSV(envMap["OAP_PINNED_SKILLS"])

	ns := &NativeSession{
		sessionID:          cfg.SessionID,
		nativeID:           "native-" + cfg.SessionID,
		cfg:                cfg,
		harnessCfg:         h.cfg,
		launchSpec:         launchSpec,
		profile:            activeProfile,
		systemPrompt:       BuildSystemPrompt(activeProfile, hasMCP, cfg.ReadOnly),
		tools:              ToolDefsForSession(activeProfile, cfg.ReadOnly, h.cfg.Store != nil),
		ctxWindow:          ctxWindow,
		reserveTokens:      reserveTok,
		maxSteps:           maxSteps,
		maxTokensPerTurn:   h.cfg.MaxTokensPerTurn,
		providerSpec:       spec,
		providerClient:     provClient,
		visionClient:       visionClient,
		fanout:             fanout,
		diffStatFn:         h.cfg.DiffStatProvider,
		verifyStatusFn:     h.cfg.VerifyStatusProvider,
		execClient:         execClient,
		stopExecd:          stopExecd,
		transcript:         transcript,
		meter:              meter,
		baseSess:           baseSess,
		managed:            managed,
		sessCtx:            sessCtx,
		sessCancel:         sessCancel,
		backstop:           backstop,
		canary:             cfg.Canary,
		prefixCold:         true,
		keepaliveHookFn:    h.cfg.CacheKeepaliveHook,
		memoryRepo:         memoryRepo,
		pinnedSkills:       pinnedSkills,
		allowedMCPServers:  append([]string(nil), h.cfg.AllowedMCPServers...),
		allowedMCPExplicit: h.cfg.AllowedMCPServers != nil,
		mcpBroker:          h.cfg.MCPProxy,
		mcpUnenforceable:   h.cfg.MCPUnenforceable,
		userSkillsDir:      h.cfg.UserSkillsDir,
	}
	enableTasks := h.cfg.EnableTaskSubagents || envMap["OAP_NATIVE_ENABLE_TASKS"] == "1"
	if spec.PricingYAML != nil && spec.PricingYAML.Native != nil {
		if spec.PricingYAML.Native.EnableTaskSubagents {
			enableTasks = true
		}
		if len(ns.harnessCfg.LSPServers) == 0 && len(spec.PricingYAML.Native.LSPServers) > 0 {
			ns.harnessCfg.LSPServers = append([]proxy.LSPServerConfig(nil), spec.PricingYAML.Native.LSPServers...)
		}
	}
	if enableTasks {
		ns.taskMgr = newTaskSubagentManager(ns, h.cfg.TaskDepth, h.cfg.taskConcurrencySem)
		if h.cfg.TaskDepth < MaxTaskSubagentDepth {
			ns.tools = append(ns.tools, TaskToolDef())
		}
	}

	managed.Emit(domain.Event{
		Type:    "session.started",
		Summary: fmt.Sprintf("started native craft session (profile=%s provider=%s model=%s)", activeProfile, spec.Name, spec.Model),
		Metadata: map[string]string{
			"harness": "native", "profile": string(activeProfile), "provider": spec.Name, "model": spec.Model, "mode": string(cfg.Mode),
		},
	})
	return ns, nil
}

func (h *NativeHarness) resolveInitialSpec(provName, modelName, configPath string, lookupEnv func(string) string) (ProviderSpec, error) {
	if h.cfg.ProviderSpec != nil {
		spec := *h.cfg.ProviderSpec
		if provName != "" {
			spec.Name = provName
			spec.Kind = inferProviderKind(provName)
		}
		if modelName != "" {
			spec.Model = modelName
		}
		if h.cfg.HTTPClient != nil && spec.HTTPClient == nil {
			spec.HTTPClient = h.cfg.HTTPClient
		}
		if h.cfg.ReasoningEffort != "" && spec.ReasoningEffort == "" {
			spec.ReasoningEffort = h.cfg.ReasoningEffort
		}
		if len(h.cfg.ModelOverrides) > 0 && len(spec.ModelOverrides) == 0 {
			spec.ModelOverrides = h.cfg.ModelOverrides
		}
		return spec, nil
	}
	spec, err := ResolveProviderSpec(provName, modelName, configPath, lookupEnv)
	if err != nil {
		return ProviderSpec{}, err
	}
	if h.cfg.HTTPClient != nil && spec.HTTPClient == nil {
		spec.HTTPClient = h.cfg.HTTPClient
	}
	if h.cfg.ReasoningEffort != "" && spec.ReasoningEffort == "" {
		spec.ReasoningEffort = h.cfg.ReasoningEffort
	}
	if len(h.cfg.ModelOverrides) > 0 {
		spec.ModelOverrides = h.cfg.ModelOverrides
	}
	return spec, nil
}

func parseAndScanEnv(env []string, backstop *security.SecretBackstop, canary *security.Canary) (map[string]string, error) {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, security.InvalidInputError("native harness env entries must be KEY=VALUE")
		}
		if canary != nil {
			if err := canary.Scan([]byte(kv)); err != nil {
				return nil, err
			}
		}
		if err := backstop.Check([]byte(kv)); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func instanceWorkDir(inst *sandbox.Instance) string {
	if inst == nil {
		return ""
	}
	return strings.TrimSpace(inst.WorkDir)
}

type pendingImageAttachment struct {
	mediaType string
	rawBytes  []byte
	caption   string
}

// NativeSession drives one Host-Brain / Sandbox-Hands interactive or benchmark session.
type NativeSession struct {
	sessionID        string
	nativeID         string
	cfg              harness.CraftOpenConfig
	harnessCfg       Config
	launchSpec       execdLaunchSpec
	profile          domain.NativeProfile
	systemPrompt     string // frozen at session open for prefix cache stability
	tools            []ToolDef
	ctxWindow        int
	reserveTokens    int
	maxSteps         int
	maxTokensPerTurn int64

	mu                     sync.Mutex
	providerSpec           ProviderSpec
	providerClient         *ProviderClient
	visionClient           *ProviderClient
	fanout                 *PromptCacheFanout
	prefixCold             bool
	requestEnds            []int
	lastWireReq            *ProviderTurnRequest
	keepaliveDisabled      atomic.Bool
	keepaliveSpentUSD      float64
	keepaliveHookFn        func(context.Context) error
	diffStatFn             func(context.Context) (added int, deleted int)
	verifyStatusFn         func() string
	execClient             *proxy.ExecClient
	stopExecd              func()
	transcript             *Transcript
	meter                  *MeterState
	baseSess               *harness.Session
	managed                *harness.ManagedSession
	taskMgr                *TaskSubagentManager
	sessCtx                context.Context
	sessCancel             context.CancelFunc
	turnCancel             context.CancelFunc
	steered                []string
	queued                 []string
	closed                 bool
	closeOnce              sync.Once
	canaryAbort            error
	backstop               *security.SecretBackstop
	canary                 *security.Canary
	memoryRepo             string
	pinnedSkills           []string
	allowedMCPServers      []string
	allowedMCPExplicit     bool
	mcpBroker              *proxy.MCPProxy
	mcpUnenforceable       bool
	userSkillsDir          string
	effectiveMCPServers    []string
	lastGuidanceDigest     string
	lastGuidanceWarnDigest string
}

func (s *NativeSession) recordCanaryAbort(err error) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	if s.canaryAbort == nil {
		s.canaryAbort = err
	}
	s.mu.Unlock()
	if s.managed != nil {
		s.managed.TriggerCanaryAbort(err)
	}
	if s.sessCancel != nil {
		s.sessCancel()
	}
}

func (s *NativeSession) getCanaryAbort() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	err := s.canaryAbort
	s.mu.Unlock()
	return err
}

// NativeSessionID returns the host-assigned session identifier.
func (s *NativeSession) NativeSessionID() string { return s.nativeID }

// Profile returns the resolved active profile ("frontier" or "assisted").
func (s *NativeSession) Profile() domain.NativeProfile { return s.profile }

// Events returns the host-monitored domain.Event stream.
func (s *NativeSession) Events() <-chan domain.Event { return s.baseSess.Events() }

// RawEntries returns a copy of all immutable raw transcript entries.
func (s *NativeSession) RawEntries() []TranscriptEntry { return s.transcript.RawEntries() }

// ProjectedTokens returns the current projected token estimate for the active model.
func (s *NativeSession) ProjectedTokens() int {
	s.mu.Lock()
	prov, mod := s.providerSpec.Name, s.providerSpec.Model
	s.mu.Unlock()
	return s.transcript.ProjectForModel(prov, mod).EstimatedTokens
}

// UpdateVerifyStatus updates the verification label shown in the live per-turn meter.
func (s *NativeSession) UpdateVerifyStatus(status string) { s.meter.UpdateVerifyStatus(status) }

// UpdateDiffStat updates the diff +A/-D counts shown in the live per-turn meter.
func (s *NativeSession) UpdateDiffStat(added, deleted int) { s.meter.UpdateDiffStat(added, deleted) }

// SetLiveTelemetryProviders wires live mid-turn diff stat and verification status providers
// (e.g. from internal/craft.Engine) so the once-per-turn [oap] meter reflects real workspace state.
func (s *NativeSession) SetLiveTelemetryProviders(diffFn func(context.Context) (int, int), verifyFn func() string) {
	s.mu.Lock()
	if diffFn != nil {
		s.diffStatFn = diffFn
	}
	if verifyFn != nil {
		s.verifyStatusFn = verifyFn
	}
	s.mu.Unlock()
}

// SetGuidanceContext configures the canonical repo root for cross-session memory and
// host-trusted guidance loading, cockpit pinned_skills, optional host-allowlisted MCP
// servers, and optional host-user skills directory.
func (s *NativeSession) SetGuidanceContext(memoryRepoRoot string, pinnedSkills, allowedMCPServers []string, userSkillsDir string) {
	s.mu.Lock()
	if trimmed := strings.TrimSpace(memoryRepoRoot); trimmed != "" {
		s.memoryRepo = trimmed
	}
	s.pinnedSkills = mergeUniqueStrings(pinnedSkills)
	if allowedMCPServers != nil {
		s.allowedMCPServers = append([]string(nil), allowedMCPServers...)
		s.allowedMCPExplicit = true
	}
	if trimmed := strings.TrimSpace(userSkillsDir); trimmed != "" {
		s.userSkillsDir = trimmed
	}
	s.mu.Unlock()
}

// SetMCPBroker attaches the live host MCPProxy broker so guidance refreshes enforce
// skill-scoped mcp_servers narrowing at runtime call and search boundaries.
func (s *NativeSession) SetMCPBroker(broker *proxy.MCPProxy) {
	s.mu.Lock()
	s.mcpBroker = broker
	s.mu.Unlock()
}

// SetMCPUnenforceable records whether host MCP servers are enabled on a subprocess
// proxy without an in-process broker, requiring skill narrowing to fail closed.
func (s *NativeSession) SetMCPUnenforceable(mcpConfigured bool) {
	s.mu.Lock()
	s.mcpUnenforceable = mcpConfigured
	s.mu.Unlock()
}

func (s *NativeSession) clearGuidanceDigest() {
	s.mu.Lock()
	s.lastGuidanceDigest = ""
	s.mu.Unlock()
}

// EffectiveMCPServers returns the active skill-narrowed subset of host-allowlisted MCP servers.
func (s *NativeSession) EffectiveMCPServers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.effectiveMCPServers...)
}

// AppendImageView attaches a validated image strictly at the conversation tail for cache safety.
func (s *NativeSession) AppendImageView(ctx context.Context, mediaType string, rawBytes []byte, caption string) (TranscriptEntry, error) {
	return s.transcript.AppendImageView(ctx, mediaType, rawBytes, caption)
}

// SwitchModel switches the active host-side provider/model mid-session gracefully;
// foreign encrypted reasoning blocks are stripped on the next projection.
func (s *NativeSession) SwitchModel(spec ProviderSpec) error {
	if s.harnessCfg.HTTPClient != nil && spec.HTTPClient == nil {
		spec.HTTPClient = s.harnessCfg.HTTPClient
	}
	if len(s.harnessCfg.ModelOverrides) > 0 && len(spec.ModelOverrides) == 0 {
		spec.ModelOverrides = s.harnessCfg.ModelOverrides
	}
	client, err := NewProviderClient(spec, s.backstop, s.canary)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return security.InvalidInputError("native session is closed")
	}
	oldProv := s.providerSpec.Name
	s.providerSpec = spec
	s.providerClient = client
	s.prefixCold = true
	s.requestEnds = nil
	s.lastWireReq = nil
	s.keepaliveSpentUSD = 0
	s.keepaliveDisabled.Store(false)
	if s.harnessCfg.ContextWindowTokens <= 0 {
		s.ctxWindow = DefaultContextWindow(s.profile, spec.Model, s.harnessCfg.ModelOverrides)
		s.meter.setContextWindow(s.ctxWindow)
	}
	s.mu.Unlock()

	s.managed.Emit(domain.Event{
		Type:     "model.switched",
		Summary:  fmt.Sprintf("switched model from %s to %s/%s", oldProv, spec.Name, spec.Model),
		Metadata: map[string]string{"from_provider": oldProv, "to_provider": spec.Name, "to_model": spec.Model},
	})
	return nil
}

// Steer injects a mid-turn steering message or executes a `/model [provider/]model` switch.
func (s *NativeSession) Steer(_ context.Context, message string) error {
	if err := s.checkOutboundText(message); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(message)
	if strings.HasPrefix(trimmed, "/model ") {
		target := strings.TrimSpace(strings.TrimPrefix(trimmed, "/model "))
		if target == "" {
			return security.InvalidInputError("/model requires a target model")
		}
		prov, mod := "", target
		if p, m, ok := strings.Cut(target, "/"); ok {
			prov, mod = p, m
		}
		lookup := s.harnessCfg.LookupEnv
		if lookup == nil {
			lookup = os.Getenv
		}
		spec, err := ResolveProviderSpec(prov, mod, s.cfg.ProviderConfigPath, lookup)
		if err != nil {
			return err
		}
		return s.SwitchModel(spec)
	}
	s.mu.Lock()
	s.steered = append(s.steered, message)
	s.mu.Unlock()
	return nil
}

// Queue buffers a follow-up message delivered on the next RunTurn invocation.
func (s *NativeSession) Queue(_ context.Context, message string) error {
	if err := s.checkOutboundText(message); err != nil {
		return err
	}
	s.mu.Lock()
	s.queued = append(s.queued, message)
	s.mu.Unlock()
	return nil
}

// Interrupt cancels an in-flight turn cleanly without terminating the session.
func (s *NativeSession) Interrupt(_ context.Context) error {
	s.mu.Lock()
	cancel := s.turnCancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

// Close shuts down idle keepalive, closes UDS ExecClient, stops oap-execd, and closes Events.
func (s *NativeSession) Close(_ context.Context) error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		turnCancel, execClient, stopExecd := s.turnCancel, s.execClient, s.stopExecd
		s.mu.Unlock()

		if turnCancel != nil {
			turnCancel()
		}
		s.sessCancel()
		if s.taskMgr != nil {
			s.taskMgr.CancelAndWait()
		}
		s.meter.StopIdleKeepalive()
		if execClient != nil {
			_ = execClient.Close()
		}
		if stopExecd != nil {
			stopExecd()
		}
		s.managed.Finish(0, nil)
	})
	return nil
}

func (s *NativeSession) checkOutboundText(text string) error {
	if s.canary != nil {
		if err := s.canary.Scan([]byte(text)); err != nil {
			return err
		}
	}
	return s.backstop.Check([]byte(text))
}

func (s *NativeSession) buildCompactionSummarizer(client *ProviderClient, spec ProviderSpec) CompactionSummarizer {
	if s.harnessCfg.CompactionSummarizer != nil {
		return s.harnessCfg.CompactionSummarizer
	}
	if client == nil {
		return nil
	}
	return func(ctx context.Context, prevSummary string, entries []TranscriptEntry, readFiles, modifiedFiles []string) (string, error) {
		var body strings.Builder
		if prevSummary != "" {
			body.WriteString("Previous checkpoint:\n")
			body.WriteString(prevSummary)
			body.WriteString("\n\n")
		}
		body.WriteString("Entries to fold into the updated structured checkpoint:\n")
		const maxSummarizerInputBytes = 28 * 1024
		for _, e := range entries {
			if e.Ephemeral || e.Role == "system" {
				continue
			}
			line := fmt.Sprintf("[%s %s] %s\n", e.ID, e.Role, strings.TrimSpace(e.Text))
			if len(line) > 1024 {
				line = line[:1024] + "...\n"
			}
			if body.Len()+len(line) > maxSummarizerInputBytes {
				body.WriteString("...[truncated older detail]\n")
				break
			}
			body.WriteString(line)
		}
		if len(readFiles) > 0 {
			body.WriteString("\nRead files: " + strings.Join(readFiles, ", ") + "\n")
		}
		if len(modifiedFiles) > 0 {
			body.WriteString("Modified files: " + strings.Join(modifiedFiles, ", ") + "\n")
		}
		prompt := "Produce a concise structured handoff checkpoint with exact Markdown headings:\n" +
			"## Goal\n## Constraints\n## Progress\n## Decisions\n## Next Steps\n## Read Files\n## Modified Files\n" +
			"Do not call any tools.\n\n" + body.String()

		sumCtx, sumCancel := context.WithTimeout(ctx, 45*time.Second)
		defer sumCancel()
		resp, err := client.StreamTurn(sumCtx, ProviderTurnRequest{
			SessionID:       s.sessionID + "-compact",
			SystemPrompt:    "You synthesize accurate, concise software engineering checkpoints. Never call tools.",
			Messages:        []TranscriptEntry{{ID: "sum-1", Role: "user", Text: prompt}},
			MaxTokens:       8192,
			ReasoningEffort: "off",
		})
		if err != nil {
			if errors.Is(err, security.ErrCanaryLeak) || ctx.Err() != nil {
				return "", err
			}
			return "", security.UpstreamFailedError("llm compaction summary rejected")
		}
		if len(resp.ToolCalls) > 0 || resp.IncompleteMaxTokens {
			return "", security.UpstreamFailedError("llm compaction summary rejected")
		}
		out := strings.TrimSpace(resp.AssistantText)
		if !strings.Contains(out, "## Goal") || (!strings.Contains(out, "## Progress") && !strings.Contains(out, "## Next Steps")) {
			return "", security.InvalidInputError("llm compaction summary lacked structured sections")
		}
		_ = spec
		return out, nil
	}
}

// RunTurn executes one full Host-Brain / Sandbox-Hands agent turn until the model finishes
// without pending tool calls.
func (s *NativeSession) RunTurn(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error) {
	if cErr := s.getCanaryAbort(); cErr != nil {
		return harness.TurnResult{
			NativeSessionID: s.nativeID, StopReason: "blocked", IsError: true,
		}, cErr
	}
	if err := s.checkOutboundText(input.Prompt); err != nil {
		if errors.Is(err, security.ErrCanaryLeak) {
			s.recordCanaryAbort(err)
		}
		return harness.TurnResult{IsError: true}, err
	}
	s.mu.Lock()
	if s.canaryAbort != nil {
		cErr := s.canaryAbort
		s.mu.Unlock()
		return harness.TurnResult{
			NativeSessionID: s.nativeID, StopReason: "blocked", IsError: true,
		}, cErr
	}
	if s.closed {
		s.mu.Unlock()
		return harness.TurnResult{IsError: true}, security.InvalidInputError("native session is closed")
	}
	queued := append([]string(nil), s.queued...)
	s.queued = nil
	turnCtx, turnCancel := context.WithCancel(ctx)
	s.turnCancel = turnCancel
	sessCtx := s.sessCtx
	s.mu.Unlock()

	stopSessWatch := context.AfterFunc(sessCtx, turnCancel)
	defer func() {
		stopSessWatch()
		turnCancel()
		s.mu.Lock()
		s.turnCancel = nil
		s.mu.Unlock()
	}()

	prompt := input.Prompt
	if len(queued) > 0 {
		prompt = prompt + "\n\n" + strings.Join(queued, "\n")
	}
	s.managed.Emit(domain.Event{
		Type:     "turn.started",
		Summary:  "started native turn",
		Metadata: map[string]string{"role": input.Role, "profile": string(s.profile)},
	})

	if _, err := s.transcript.Append(turnCtx, domain.CraftEntryUser, TranscriptEntry{
		Role: "user", Text: prompt, Pinned: len(s.transcript.RawEntries()) == 0,
	}); err != nil {
		if cErr := s.getCanaryAbort(); cErr != nil {
			return harness.TurnResult{
				NativeSessionID: s.nativeID, StopReason: "blocked", IsError: true,
			}, cErr
		}
		return harness.TurnResult{IsError: true}, err
	}
	if gerr := s.refreshGuidanceTail(turnCtx); gerr != nil {
		if errors.Is(gerr, security.ErrCanaryLeak) {
			s.managed.TriggerCanaryAbort(gerr)
		}
		return harness.TurnResult{
			NativeSessionID: s.nativeID,
			StopReason:      "blocked",
			IsError:         true,
		}, gerr
	}

	var (
		totalUsage       domain.UsageSummary
		totalToolCalls   int
		lastAssistantTxt string
		stitchedText     strings.Builder
		lastStopReason   string
		lastEditSnap     *ContextEditSnapshot
		emptyRetries     int
		maxTokCont       int
	)
	defer func() {
		if lastEditSnap != nil {
			s.transcript.RollbackContextEdits(*lastEditSnap)
		}
	}()

	for step := 0; step < s.maxSteps; step++ {
		if cErr := s.getCanaryAbort(); cErr != nil {
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, cErr
		}
		if turnCtx.Err() != nil {
			if cErr := s.getCanaryAbort(); cErr != nil {
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, cErr
			}
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "interrupted", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, turnCtx.Err()
		}

		s.mu.Lock()
		steered := append([]string(nil), s.steered...)
		s.steered = nil
		provClient, provSpec, ctxWindow := s.providerClient, s.providerSpec, s.ctxWindow
		s.mu.Unlock()

		for _, msg := range steered {
			if _, err := s.transcript.Append(turnCtx, domain.CraftEntryUser, TranscriptEntry{Role: "user", Text: "[steer] " + msg}); err != nil {
				return harness.TurnResult{IsError: true}, err
			}
		}

		if s.profile == domain.NativeProfileAssisted {
			summarizer := s.buildCompactionSummarizer(provClient, provSpec)
			var comp CompactionResult
			if summarizer != nil {
				comp = s.transcript.CompactStructured(turnCtx, ctxWindow, s.reserveTokens, false, "threshold", summarizer)
			} else {
				comp = s.transcript.CompactAssisted(ctxWindow, s.reserveTokens)
			}
			if comp.FatalErr != nil {
				if errors.Is(comp.FatalErr, security.ErrCanaryLeak) {
					s.recordCanaryAbort(comp.FatalErr)
				} else if cErr := s.getCanaryAbort(); cErr != nil {
					return harness.TurnResult{
						NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
						StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
					}, cErr
				}
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, comp.FatalErr
			}
			if comp.Applied {
				s.resetCacheAnchors()
				s.meter.InvalidateContextTokens()
				s.meter.EmitCompactionCost(comp)
				s.clearGuidanceDigest()
				if gerr := s.refreshGuidanceTail(turnCtx); gerr != nil {
					if errors.Is(gerr, security.ErrCanaryLeak) {
						s.managed.TriggerCanaryAbort(gerr)
					}
					return harness.TurnResult{
						NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
						StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
					}, gerr
				}
			}
		}

		if lastEditSnap != nil {
			// Clear pre-edit cache anchors BEFORE dispatching the newly projected post-edit payload.
			s.resetCacheAnchors()
			if s.transcript.GuidanceEditedSince(*lastEditSnap) || !s.transcript.HasActiveGuidanceNote() {
				s.clearGuidanceDigest()
				if gerr := s.refreshGuidanceTail(turnCtx); gerr != nil {
					if errors.Is(gerr, security.ErrCanaryLeak) {
						s.managed.TriggerCanaryAbort(gerr)
					}
					return harness.TurnResult{
						NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
						StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
					}, gerr
				}
			}
		}
		if s.maxTokensPerTurn > 0 {
			spent := totalUsage.InputTokens + totalUsage.OutputTokens
			if spent >= s.maxTokensPerTurn || (step > 0 && spent+int64(s.ProjectedTokens()) > s.maxTokensPerTurn) {
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "token_budget_exceeded", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, errTaskTokenBudgetExceeded
			}
		}
		resp, err := s.dispatchProviderStep(turnCtx, provClient, provSpec, lastEditSnap)
		if err != nil {
			if lastEditSnap != nil {
				s.transcript.RollbackContextEdits(*lastEditSnap)
				s.resetCacheAnchors()
				lastEditSnap = nil
			}
			if errors.Is(err, security.ErrCanaryLeak) {
				s.recordCanaryAbort(err)
			} else if cErr := s.getCanaryAbort(); cErr != nil {
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, cErr
			}
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "error", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, err
		}
		// Provider accepted the projected payload: commit staged context_edit rows to host SQLite.
		hadPendingEdit := lastEditSnap != nil
		if cerr := s.transcript.CommitContextEdits(turnCtx); cerr != nil {
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "error", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, cerr
		}
		if hadPendingEdit {
			s.meter.InvalidateContextTokens()
		}
		lastEditSnap = nil
		if resp.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "provider response redacted: secret pattern detected"})
		}

		usd := s.meter.RecordProviderUsage(provSpec.Name, provSpec.Model, resp.Usage)
		stepUsage := domain.UsageSummary{
			Requests:              1,
			InputTokens:           resp.Usage.InputTokens,
			CachedInputTokens:     resp.Usage.CachedInputTokens,
			CacheWriteInputTokens: resp.Usage.CacheWriteInputTokens,
			OutputTokens:          resp.Usage.OutputTokens,
			EstimatedUSD:          usd,
			Providers:             []string{provSpec.Name},
			LastModel:             provSpec.Model,
		}
		totalUsage.Add(stepUsage)
		lastStopReason = resp.StopReason

		// Empty-reply 3x retry when model returned neither text nor tool calls (excluding refusals).
		if strings.TrimSpace(resp.AssistantText) == "" && len(resp.ToolCalls) == 0 && resp.StopReason != "refusal" {
			if emptyRetries < maxEmptyReplyRetries {
				emptyRetries++
				s.transcript.AppendSystemNote("[oap] empty response received; continue the task or provide your concise final response.")
				continue
			}
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "error", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, security.UpstreamFailedError("provider returned consecutive empty responses")
		}
		emptyRetries = 0

		if _, err := s.transcript.Append(turnCtx, domain.CraftEntryAssistant, TranscriptEntry{
			Role: "assistant", Text: resp.AssistantText, TextBlocks: resp.TextBlocks, ToolCalls: resp.ToolCalls,
			ProviderOrigin: provSpec.Name, ModelOrigin: provSpec.Model, ReasoningBlocks: resp.ReasoningBlocks,
			Usage: &stepUsage,
		}); err != nil {
			return harness.TurnResult{IsError: true}, err
		}

		if len(resp.ToolCalls) == 0 {
			if resp.AssistantText != "" {
				stitchedText.WriteString(resp.AssistantText)
				lastAssistantTxt = stitchedText.String()
			}
			// Automatic bounded continuation when cut off by max_tokens without tool calls.
			if resp.IncompleteMaxTokens && resp.AssistantText != "" && maxTokCont < maxMaxTokensCont {
				maxTokCont++
				if _, err := s.transcript.Append(turnCtx, domain.CraftEntryUser, TranscriptEntry{
					Role: "user", Text: "Continue from where your response stopped.",
				}); err != nil {
					return harness.TurnResult{IsError: true}, err
				}
				continue
			}
			if cErr := s.getCanaryAbort(); cErr != nil {
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, cErr
			}
			if lastAssistantTxt != "" {
				s.managed.Emit(domain.Event{Type: "agent.message", Summary: lastAssistantTxt})
			}
			s.managed.Emit(domain.Event{
				Type: "turn.completed", Summary: "completed native turn",
				Metadata: map[string]string{"stop_reason": lastStopReason, "profile": string(s.profile)},
			})
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: lastStopReason, ToolCalls: totalToolCalls, Usage: totalUsage,
			}, nil
		}

		maxTokCont = 0
		stitchedText.Reset()
		lastAssistantTxt = resp.AssistantText

		var pendingImages []pendingImageAttachment
		for tcIdx, tc := range resp.ToolCalls {
			totalToolCalls++
			var (
				toolOut   string
				isToolErr bool
				editSnap  *ContextEditSnapshot
				imgAttach *pendingImageAttachment
				fatalErr  error
			)
			if tc.Truncated {
				toolOut = fmt.Sprintf("tool call %q was truncated due to stop_reason=%s; retry with smaller arguments or split edits", tc.Name, tc.TruncatedReason)
				isToolErr = true
			} else {
				toolOut, isToolErr, editSnap, imgAttach, fatalErr = s.executeToolCall(turnCtx, tc)
			}
			if fatalErr != nil {
				if errors.Is(fatalErr, security.ErrCanaryLeak) {
					s.recordCanaryAbort(fatalErr)
				} else if cErr := s.getCanaryAbort(); cErr != nil {
					return harness.TurnResult{
						NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
						StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
					}, cErr
				} else {
					// Record synthetic error tool_result entries for this and all remaining calls on
					// any non-canary early exit (interruption, secret block, etc.) so subsequent turns
					// never see orphaned tool_use blocks.
					reasonText := "[tool execution aborted]"
					if errors.Is(fatalErr, context.Canceled) || errors.Is(fatalErr, context.DeadlineExceeded) {
						reasonText = "[interrupted by operator]"
					} else if errors.Is(fatalErr, security.ErrSecretDetected) {
						reasonText = "[blocked: secret pattern detected]"
					}
					s.appendSyntheticToolResults(ctx, resp.ToolCalls[tcIdx:], reasonText)
				}
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, fatalErr
			}
			if editSnap != nil && lastEditSnap == nil {
				lastEditSnap = editSnap
			}
			if imgAttach != nil {
				pendingImages = append(pendingImages, *imgAttach)
			}

			// Persist verbatim tool_result without post-append mutation so SQLite == in-memory;
			// Transcript.ProjectForModel deterministically renders [entry_id=<id>] headers!
			storedEntry, aerr := s.transcript.Append(turnCtx, domain.CraftEntryToolResult, TranscriptEntry{
				Role: "tool_result", ToolCallID: tc.ID, ToolName: tc.Name, Text: toolOut, IsToolError: isToolErr,
			})
			if aerr != nil {
				if errors.Is(aerr, security.ErrCanaryLeak) {
					s.recordCanaryAbort(aerr)
				} else if cErr := s.getCanaryAbort(); cErr != nil {
					return harness.TurnResult{
						NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
						StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
					}, cErr
				} else {
					s.appendSyntheticToolResults(ctx, resp.ToolCalls[tcIdx:], "[interrupted while persisting tool result]")
				}
				return harness.TurnResult{IsError: true}, aerr
			}

			s.managed.Emit(domain.Event{
				Type:     "tool.result",
				Summary:  fmt.Sprintf("tool %s completed (entry_id=%s)", tc.Name, storedEntry.ID),
				Metadata: map[string]string{"tool": tc.Name, "entry_id": storedEntry.ID, "error": fmt.Sprintf("%t", isToolErr)},
			})
		}

		// Append any view_image attachments strictly at the conversation tail after the tool_result batch.
		for _, img := range pendingImages {
			if _, ierr := s.transcript.AppendImageView(turnCtx, img.mediaType, img.rawBytes, img.caption); ierr != nil {
				if errors.Is(ierr, security.ErrCanaryLeak) {
					s.recordCanaryAbort(ierr)
					return harness.TurnResult{
						NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
						StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
					}, ierr
				}
				s.managed.Emit(domain.Event{
					Type:     "tool.warning",
					Summary:  "view_image tail attachment failed",
					Metadata: map[string]string{"tool": "view_image"},
				})
				s.transcript.AppendSystemNote("[oap] warning: view_image tail attachment could not be persisted")
			}
		}

		// Refresh live workspace diff & verify status ONCE per turn and append a single [oap] meter note!
		s.mu.Lock()
		diffFn, verifyFn := s.diffStatFn, s.verifyStatusFn
		s.mu.Unlock()
		if diffFn != nil {
			a, d := diffFn(turnCtx)
			s.meter.UpdateDiffStat(a, d)
		}
		if verifyFn != nil {
			s.meter.UpdateVerifyStatus(verifyFn())
		}
		meterLine := s.meter.FormatLine(s.ProjectedTokens())
		s.transcript.AppendSystemNote(meterLine)
		if gerr := s.refreshGuidanceTail(turnCtx); gerr != nil {
			if errors.Is(gerr, security.ErrCanaryLeak) {
				s.managed.TriggerCanaryAbort(gerr)
			}
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, gerr
		}
	}

	if cErr := s.getCanaryAbort(); cErr != nil {
		return harness.TurnResult{
			NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
			StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
		}, cErr
	}

	return harness.TurnResult{
		NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
		StopReason: "max_steps", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
	}, security.PluginFailedError("native turn exceeded maximum step limit")
}

func (s *NativeSession) resetCacheAnchors() {
	s.mu.Lock()
	s.requestEnds = nil
	s.lastWireReq = nil
	s.mu.Unlock()
}

func (s *NativeSession) appendSyntheticToolResults(ctx context.Context, rem []ToolCall, reason string) {
	if len(rem) == 0 {
		return
	}
	pairCtx, pairCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer pairCancel()
	for _, remTC := range rem {
		_, _ = s.transcript.Append(pairCtx, domain.CraftEntryToolResult, TranscriptEntry{
			Role: "tool_result", ToolCallID: remTC.ID, ToolName: remTC.Name,
			Text: reason, IsToolError: true,
		})
	}
}

func (s *NativeSession) dispatchProviderStep(ctx context.Context, client *ProviderClient, spec ProviderSpec, editSnap *ContextEditSnapshot) (ProviderTurnResponse, error) {
	onDelta := func(delta string) { s.managed.Emit(domain.Event{Type: "agent.delta", Summary: delta}) }
	overflowAttempts := 0
	rolledBackEdit := false

	for {
		proj := s.transcript.ProjectForModel(spec.Name, spec.Model)
		if proj.ReasoningBlocksDropped > 0 {
			s.meter.EmitReasoningDrop("foreign", spec.Name, spec.Model, proj.ReasoningBlocksDropped)
		}

		s.mu.Lock()
		reqEnds := append([]int(nil), s.requestEnds...)
		cold := s.prefixCold
		fanout := s.fanout
		ctxWindow := s.ctxWindow
		s.mu.Unlock()

		var lease *CacheFanoutLease
		if cold && fanout != nil {
			key := BuildCacheFanoutKey(spec.Name, spec.Model, spec.BaseURL, s.systemPrompt, spec.ReasoningEffort, s.tools)
			var ferr error
			lease, ferr = fanout.Acquire(ctx, key)
			if ferr != nil {
				return ProviderTurnResponse{}, ferr
			}
		}

		resp, err := func() (ProviderTurnResponse, error) {
			if lease != nil {
				// Panic-safe release: ReleaseFailed is a no-op once MarkWarmed has settled the lease.
				defer lease.ReleaseFailed()
			}
			var onFirstChunk func()
			if lease != nil && lease.IsLeader() {
				onFirstChunk = lease.MarkWarmed
			}
			turnReq := ProviderTurnRequest{
				SessionID:        s.sessionID,
				SystemPrompt:     s.systemPrompt,
				Tools:            s.tools,
				Messages:         proj.Messages,
				ReasoningEffort:  spec.ReasoningEffort,
				CacheBreakpoints: reqEnds,
				OnTextDelta:      onDelta,
				OnFirstChunk:     onFirstChunk,
			}
			r, rerr := client.StreamTurn(ctx, turnReq)
			if rerr == nil {
				if lease != nil {
					lease.MarkWarmed()
				}
				s.mu.Lock()
				// Guard against clobbering a concurrent mid-turn SwitchModel's fresh cache state.
				if s.providerClient == client {
					s.prefixCold = false
					s.keepaliveSpentUSD = 0
					reqCopy := turnReq
					reqCopy.OnTextDelta = nil
					reqCopy.OnFirstChunk = nil
					s.lastWireReq = &reqCopy
					if len(proj.Messages) > 0 {
						s.requestEnds = append(s.requestEnds, len(proj.Messages))
						if len(s.requestEnds) > 8 {
							s.requestEnds = s.requestEnds[len(s.requestEnds)-8:]
						}
					}
				}
				s.mu.Unlock()
			}
			return r, rerr
		}()
		if err == nil {
			return resp, nil
		}

		// Automatic emergency overflow compaction on HTTP 413 / context_length_exceeded (BOTH frontier & assisted!).
		var overflowErr *ProviderOverflowError
		if errors.As(err, &overflowErr) && overflowAttempts < maxOverflowCompactions {
			overflowAttempts++
			comp := s.transcript.CompactStructured(ctx, ctxWindow, s.reserveTokens, true, "overflow_413", s.buildCompactionSummarizer(client, spec))
			if comp.FatalErr != nil {
				return ProviderTurnResponse{}, comp.FatalErr
			}
			if comp.Applied {
				s.resetCacheAnchors()
				s.meter.InvalidateContextTokens()
				s.meter.EmitCompactionCost(comp)
				s.clearGuidanceDigest()
				if gerr := s.refreshGuidanceTail(ctx); gerr != nil {
					return ProviderTurnResponse{}, gerr
				}
				continue
			}
		}

		// Automatic rollback + single retry when a context_edit projection triggered HTTP 400/422.
		var structErr *ProviderStructuralError
		if errors.As(err, &structErr) && editSnap != nil && !rolledBackEdit {
			rolledBackEdit = true
			s.transcript.RollbackContextEdits(*editSnap)
			s.resetCacheAnchors()
			s.meter.InvalidateContextTokens()
			s.managed.Emit(domain.Event{Type: "context_edit.rollback", Summary: "rolled back invalid context_edit projection after provider 4xx"})
			continue
		}

		return ProviderTurnResponse{}, err
	}
}

func (s *NativeSession) isToolAllowed(name string) bool {
	for _, td := range s.tools {
		if td.Name == name {
			return true
		}
	}
	return false
}

func classifyToolErr(label string, err error) (string, error) {
	if errors.Is(err, security.ErrCanaryLeak) || errors.Is(err, security.ErrSecretDetected) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "", err
	}
	return label + ": " + err.Error(), nil
}

func (s *NativeSession) ensureExecClient(ctx context.Context) (*proxy.ExecClient, error) {
	s.mu.Lock()
	cur := s.execClient
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, security.InvalidInputError("native session is closed")
	}
	if cur != nil && !cur.Poisoned() {
		return cur, nil
	}
	// Re-launch oap-execd cleanly after a mid-RPC Interrupt() poisoned the previous transport.
	newClient, newStop, err := launchSandboxExecd(ctx, s.launchSpec)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = newClient.Close()
		if newStop != nil {
			newStop()
		}
		return nil, security.InvalidInputError("native session is closed")
	}
	oldStop := s.stopExecd
	s.execClient = newClient
	s.stopExecd = newStop
	s.mu.Unlock()
	if oldStop != nil {
		oldStop()
	}
	return newClient, nil
}

func decodeJSON(raw []byte, dst any) bool {
	return json.Unmarshal(raw, dst) == nil
}

func (s *NativeSession) startInBashCacheKeepalive(ctx context.Context) func() error {
	s.mu.Lock()
	provClient := s.providerClient
	provSpec := s.providerSpec
	lastReq := s.lastWireReq
	hookFn := s.keepaliveHookFn
	customEvery := s.harnessCfg.CacheKeepaliveEvery
	s.mu.Unlock()

	if hookFn == nil && (s.keepaliveDisabled.Load() || provClient == nil || !provClient.IsCacheWarmingReplayable() || lastReq == nil) {
		return func() error { return nil }
	}

	interval := customEvery
	if interval <= 0 {
		caps := LookupModelCapabilities(provSpec.Model, s.harnessCfg.ModelOverrides)
		ttl := time.Duration(caps.CacheTTLS) * time.Second
		if ttl <= 0 {
			ttl = 300 * time.Second
		}
		interval = min(time.Duration(float64(ttl)*0.8), ttl-10*time.Second)
		if interval <= 0 {
			return func() error { return nil }
		}
	}

	kaCtx, kaCancel := context.WithCancel(ctx)
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		fatalErr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-kaCtx.Done():
				return
			case <-ticker.C:
				if hookFn != nil {
					_ = hookFn(kaCtx)
					continue
				}
				if s.keepaliveDisabled.Load() {
					return
				}
				s.mu.Lock()
				if s.providerClient != provClient {
					s.mu.Unlock()
					return
				}
				spent := s.keepaliveSpentUSD
				s.mu.Unlock()

				dec := EvaluateCacheKeepalive(provSpec.Model, s.meter.LastCachedTokens(), spent, 1.0, s.harnessCfg.ModelOverrides)
				if !dec.ShouldWarm {
					s.managed.Emit(domain.Event{
						Type:     "cache_keepalive",
						Summary:  "skipped in-bash cache keepalive: " + dec.Reason,
						Metadata: map[string]string{"status": dec.Reason},
					})
					return
				}
				u, perr := provClient.SendCacheKeepalive(kaCtx, *lastReq)
				if perr != nil {
					if errors.Is(perr, security.ErrCanaryLeak) {
						errMu.Lock()
						fatalErr = perr
						errMu.Unlock()
						s.recordCanaryAbort(perr)
						return
					}
					if kaCtx.Err() != nil {
						return
					}
					s.managed.Emit(domain.Event{
						Type:     "cache_keepalive",
						Summary:  "in-bash cache keepalive ping failed",
						Metadata: map[string]string{"status": "error"},
					})
					continue
				}
				s.mu.Lock()
				if s.providerClient != provClient {
					s.mu.Unlock()
					return
				}
				if u.CacheWriteInputTokens > 0 || u.CachedInputTokens == 0 {
					// Auto-disable keepalive immediately if a ping triggers a cache write or misses cache!
					s.keepaliveDisabled.Store(true)
					s.mu.Unlock()
					status := "disabled_cache_write"
					summary := "disabled cache keepalive after ping triggered a cache write"
					if u.CacheWriteInputTokens == 0 {
						status = "disabled_cache_miss"
						summary = "disabled cache keepalive after ping returned zero cached tokens"
					}
					s.managed.Emit(domain.Event{
						Type:    "cache_keepalive",
						Summary: summary,
						Metadata: map[string]string{
							"status":             status,
							"cache_write_tokens": fmt.Sprintf("%d", u.CacheWriteInputTokens),
							"cached_tokens":      fmt.Sprintf("%d", u.CachedInputTokens),
						},
					})
					return
				}
				s.keepaliveSpentUSD += dec.RefreshCostUSD
				s.mu.Unlock()
				s.managed.Emit(domain.Event{
					Type:     "cache_keepalive",
					Summary:  fmt.Sprintf("warmed prompt cache during bash (cached=%d)", u.CachedInputTokens),
					Metadata: map[string]string{"status": "ok", "cached_tokens": fmt.Sprintf("%d", u.CachedInputTokens)},
				})
			}
		}
	}()
	return func() error {
		kaCancel()
		wg.Wait()
		errMu.Lock()
		defer errMu.Unlock()
		return fatalErr
	}
}

func (s *NativeSession) executeToolCall(ctx context.Context, tc ToolCall) (output string, isToolErr bool, editSnap *ContextEditSnapshot, imgAttach *pendingImageAttachment, fatalErr error) {
	s.managed.Emit(domain.Event{
		Type: "tool.call", Summary: "tool call: " + tc.Name,
		Metadata: map[string]string{"tool": tc.Name, "call_id": tc.ID},
	})
	if !s.isToolAllowed(tc.Name) {
		return fmt.Sprintf("tool %q is not enabled in %s profile", tc.Name, s.profile), true, nil, nil, nil
	}

	// Host-owned append-only context_edit and read-only cross-session memory tools NEVER cross
	// the UDS boundary into oap-execd.
	switch tc.Name {
	case "context_edit":
		var params struct {
			Ops []harness.ContextEditOp `json:"ops"`
		}
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid context_edit arguments", true, nil, nil, nil
		}
		snap := s.transcript.SnapshotContextEdits()
		applied, err := s.transcript.ApplyContextEdits(ctx, params.Ops)
		if err != nil {
			msg, ferr := classifyToolErr("context_edit rejected", err)
			return msg, true, nil, nil, ferr
		}
		return fmt.Sprintf("applied %d host-owned context_edit op(s); immutable raw history preserved", len(applied)), false, &snap, nil, nil
	case "find_session":
		out, isErr, ferr := s.executeFindSession(ctx, tc.Arguments)
		return out, isErr, nil, nil, ferr
	case "read_session":
		out, isErr, ferr := s.executeReadSession(ctx, tc.Arguments)
		return out, isErr, nil, nil, ferr
	}

	if s.cfg.OnPermission != nil {
		dec, perr := s.cfg.OnPermission(ctx, buildPermissionRequest(tc))
		if perr != nil {
			msg, ferr := classifyToolErr("permission denied by host hook", perr)
			return msg, true, nil, nil, ferr
		}
		if !dec.Allow {
			return "permission denied: " + firstNonEmpty(strings.TrimSpace(dec.Reason), "denied by host policy"), true, nil, nil, nil
		}
	}

	// Host-owned bounded Task subagent executes on host without exposing credentials to sandbox.
	if tc.Name == "task" {
		out, isErr, ferr := s.executeTaskSubagentTool(ctx, tc)
		return out, isErr, nil, nil, ferr
	}

	if s.cfg.ReadOnly && tc.Name != "read" && tc.Name != "view_image" && tc.Name != "view_media" {
		return "permission denied: read-only session blocks tool execution", true, nil, nil, nil
	}

	execClient, err := s.ensureExecClient(ctx)
	if err != nil {
		msg, ferr := classifyToolErr("exec-agent unavailable", err)
		return msg, true, nil, nil, ferr
	}

	switch tc.Name {
	case "bash":
		var params proxy.ExecBashParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid bash arguments", true, nil, nil, nil
		}
		params.CallID = tc.ID
		stopKeepalive := s.startInBashCacheKeepalive(ctx)
		res, err := execClient.Bash(ctx, params)
		if kaErr := stopKeepalive(); kaErr != nil {
			return "", true, nil, nil, kaErr
		}
		if err != nil {
			msg, ferr := classifyToolErr("bash execution error", err)
			return msg, true, nil, nil, ferr
		}
		if res.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "bash tool output redacted: secret pattern detected"})
		}
		hdr := fmt.Sprintf("exit_code=%d duration_ms=%d timeout_s=%d", res.ExitCode, res.DurationMS, res.EffectiveTimeoutS)
		if res.TimedOut {
			hdr += " timed_out=true"
		}
		if res.ShellExitedEarly {
			hdr += fmt.Sprintf(" shell_exited_early=true shell_exit_ms=%d", res.ShellExitMS)
		}
		if res.TimeoutClamped {
			hdr += " timeout_clamped=true"
		}
		if res.Truncated && res.SpillPath != "" {
			hdr += " spill_path=" + res.SpillPath
		}
		return hdr + "\n" + res.Output, res.ExitCode != 0, nil, nil, nil

	case "read":
		var params proxy.ExecReadParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid read arguments", true, nil, nil, nil
		}
		res, err := execClient.Read(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("read error", err)
			return msg, true, nil, nil, ferr
		}
		if res.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "read tool output redacted: secret pattern detected"})
		}
		header := fmt.Sprintf("[%s#%s] lines=%d..%d/%d", res.Path, res.Tag, res.StartLine, res.EndLine, res.TotalLines)
		if res.Tag == "" {
			header = fmt.Sprintf("file=%s lines=%d..%d/%d", res.Path, res.StartLine, res.EndLine, res.TotalLines)
		}
		return header + "\n" + res.Content, false, nil, nil, nil

	case "write":
		var params proxy.ExecWriteParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid write arguments", true, nil, nil, nil
		}
		res, err := execClient.Write(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("write error", err)
			return msg, true, nil, nil, ferr
		}
		out := fmt.Sprintf("wrote %d bytes to %s", res.BytesWritten, res.Path)
		if diagText, derr := s.formatDeferredLSPDiagnostics(ctx, []string{res.Path}); derr != nil {
			return "", true, nil, nil, derr
		} else if diagText != "" {
			out += diagText
		}
		return out, false, nil, nil, nil

	case "edit":
		var params proxy.ExecEditParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid edit arguments", true, nil, nil, nil
		}
		res, err := execClient.Edit(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("edit error", err)
			return msg, true, nil, nil, ferr
		}
		if res.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "edit tool diagnostics redacted: secret pattern detected"})
		}
		if !res.Applied {
			return firstNonEmpty(res.Diagnostics, "edit was not applied"), true, nil, nil, nil
		}
		parts := make([]string, 0, len(res.FilesEdited))
		for _, f := range res.FilesEdited {
			if tag := res.Tags[f]; tag != "" {
				parts = append(parts, fmt.Sprintf("[%s#%s]", f, tag))
			} else {
				parts = append(parts, f)
			}
		}
		msg := fmt.Sprintf("edited %d file(s): %s", len(res.FilesEdited), strings.Join(parts, ", "))
		if res.Fuzzy {
			msg += " (fuzzy line-widening fallback)"
		}
		if res.Relocated && res.Diagnostics != "" {
			msg += " (" + res.Diagnostics + ")"
		}
		if diagText, derr := s.formatDeferredLSPDiagnostics(ctx, res.FilesEdited); derr != nil {
			return "", true, nil, nil, derr
		} else if diagText != "" {
			msg += diagText
		}
		return msg, false, nil, nil, nil

	case "apply_patch":
		var params proxy.ExecApplyPatchParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid apply_patch arguments", true, nil, nil, nil
		}
		res, err := execClient.ApplyPatch(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("apply_patch error", err)
			return msg, true, nil, nil, ferr
		}
		msg := fmt.Sprintf("patched %d file(s) (%s), hunks=%d", len(res.FilesPatched), strings.Join(res.FilesPatched, ","), res.HunksApplied)
		if diagText, derr := s.formatDeferredLSPDiagnostics(ctx, res.FilesPatched); derr != nil {
			return "", true, nil, nil, derr
		} else if diagText != "" {
			msg += diagText
		}
		return msg, false, nil, nil, nil

	case "view_image":
		var params struct {
			Path    string `json:"path"`
			Caption string `json:"caption"`
		}
		if !decodeJSON(tc.Arguments, &params) || strings.TrimSpace(params.Path) == "" {
			return "invalid view_image arguments: path is required", true, nil, nil, nil
		}
		if err := s.checkOutboundText(params.Caption); err != nil {
			msg, ferr := classifyToolErr("view_image caption blocked", err)
			return msg, true, nil, nil, ferr
		}
		res, err := execClient.ReadImage(ctx, proxy.ExecReadImageParams{Path: params.Path})
		if err != nil {
			msg, ferr := classifyToolErr("view_image error", err)
			return msg, true, nil, nil, ferr
		}
		rawBytes, derr := base64.StdEncoding.DecodeString(res.DataBase64)
		if derr != nil {
			msg, ferr := classifyToolErr("view_image malformed image bytes", derr)
			return msg, true, nil, nil, ferr
		}
		if len(rawBytes) == 0 || len(rawBytes) > maxImageAttachmentBytes {
			return "view_image error: image payload is empty or exceeds size limit", true, nil, nil, nil
		}
		sum := sha256.Sum256(rawBytes)
		shortSHA := hex.EncodeToString(sum[:])[:12]
		caption := strings.TrimSpace(params.Caption)
		if caption == "" {
			caption = fmt.Sprintf("Image %s (%s, %dx%d, sha256=%s)", res.Path, res.MediaType, res.Width, res.Height, shortSHA)
		}
		if err := s.checkOutboundText(caption); err != nil {
			msg, ferr := classifyToolErr("view_image caption blocked", err)
			return msg, true, nil, nil, ferr
		}
		attach := &pendingImageAttachment{mediaType: res.MediaType, rawBytes: rawBytes, caption: caption}
		return fmt.Sprintf("queued %s (%s, %dx%d, %d bytes, sha256=%s) at tail (append_view)", res.Path, res.MediaType, res.Width, res.Height, res.SizeBytes, shortSHA), false, nil, attach, nil

	case "view_media":
		var params struct {
			Path string `json:"path"`
			Goal string `json:"goal"`
		}
		if !decodeJSON(tc.Arguments, &params) || strings.TrimSpace(params.Path) == "" || strings.TrimSpace(params.Goal) == "" {
			return "invalid view_media arguments: path and goal are required", true, nil, nil, nil
		}
		if err := s.checkOutboundText(params.Goal); err != nil {
			msg, ferr := classifyToolErr("view_media goal blocked", err)
			return msg, true, nil, nil, ferr
		}
		res, err := execClient.ReadImage(ctx, proxy.ExecReadImageParams{Path: params.Path})
		if err != nil {
			msg, ferr := classifyToolErr("view_media error", err)
			return msg, true, nil, nil, ferr
		}
		rawBytes, derr := base64.StdEncoding.DecodeString(res.DataBase64)
		if derr != nil {
			msg, ferr := classifyToolErr("view_media malformed image bytes", derr)
			return msg, true, nil, nil, ferr
		}
		sum := sha256.Sum256(rawBytes)
		shortSHA := hex.EncodeToString(sum[:])[:12]
		out, ferr := s.distillMediaSeparateContext(ctx, res, rawBytes, shortSHA, params.Goal)
		if ferr != nil {
			return "", true, nil, nil, ferr
		}
		return out, false, nil, nil, nil

	default:
		return "unsupported tool", true, nil, nil, nil
	}
}

func (s *NativeSession) distillMediaSeparateContext(ctx context.Context, img proxy.ExecReadImageResult, rawBytes []byte, shortSHA, goal string) (string, error) {
	s.mu.Lock()
	vc := s.visionClient
	if vc == nil {
		vc = s.providerClient
	}
	s.mu.Unlock()

	fallbackMeta := fmt.Sprintf("media=%s type=%s size=%dB dimensions=%dx%d sha256=%s (vision distillation unavailable; call view_image to inspect directly)",
		img.Path, img.MediaType, img.SizeBytes, img.Width, img.Height, shortSHA)
	if vc == nil {
		return fallbackMeta, nil
	}

	distillCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	resp, err := vc.StreamTurn(distillCtx, ProviderTurnRequest{
		SessionID:    s.sessionID + "-media-" + shortSHA,
		SystemPrompt: "You inspect visual artifacts in an isolated context and answer the caller's goal accurately and concisely. Never call tools.",
		Messages: []TranscriptEntry{{
			ID:   "media-1",
			Role: "user",
			Text: "Goal: " + strings.TrimSpace(goal),
			Images: []ImageAttachment{{
				MediaType:  img.MediaType,
				DataBase64: base64.StdEncoding.EncodeToString(rawBytes),
				Caption:    img.Path,
				BlobSHA256: shortSHA,
			}},
		}},
		MaxTokens:       8192,
		ReasoningEffort: "off",
	})
	if err != nil {
		if errors.Is(err, security.ErrCanaryLeak) || ctx.Err() != nil {
			return "", err
		}
		return fallbackMeta, nil
	}
	if resp.Redacted {
		s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "view_media distilled output redacted: secret pattern detected"})
	}
	txt := strings.TrimSpace(resp.AssistantText)
	if txt == "" {
		return fallbackMeta, nil
	}
	if s.canary != nil {
		if cerr := s.canary.Scan([]byte(txt)); cerr != nil {
			return "", cerr
		}
	}
	if s.backstop.HasSecret([]byte(txt)) {
		s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "view_media distilled output redacted: secret pattern detected"})
		txt = redactLines(txt, s.backstop, "")
	}
	return fmt.Sprintf("[view_media %s (%s %dx%d sha256=%s)]\n%s", img.Path, img.MediaType, img.Width, img.Height, shortSHA, txt), nil
}

func buildPermissionRequest(tc ToolCall) harness.PermissionRequest {
	req := harness.PermissionRequest{ID: tc.ID, Tool: tc.Name, Action: tc.Name}
	var fields map[string]any
	if json.Unmarshal(tc.Arguments, &fields) == nil {
		if cmd, ok := fields["command"].(string); ok {
			req.Command = cmd
		}
		if p, ok := fields["path"].(string); ok {
			req.Path = p
		}
	}
	return req
}

type execdLaunchSpec struct {
	mode           domain.CraftTrustMode
	workDir        string
	runner         sandbox.Runner
	instance       *sandbox.Instance
	shimBinary     string
	proxySocket    string
	placeholder    string
	existingSocket string
	maxTimeoutS    int
	spillDir       string
	mcpSockPath    string
	mcpBaseURL     string
	backstop       *security.SecretBackstop
	canary         *security.Canary
	forceInProc    bool
}

func buildExecdArgv(bin, sock, workDir string, maxTimeoutS int, spillDir, mcpSock, placeholder string) []string {
	argv := []string{
		bin, "shim", "--exec-agent",
		"--sock", sock,
		"--workdir", workDir,
		"--max-cmd-timeout", fmt.Sprintf("%d", maxTimeoutS),
		"--spill-dir", spillDir,
	}
	if mcpSock != "" {
		argv = append(argv, "--mcp-sock", mcpSock)
		if placeholder != "" {
			argv = append(argv, "--placeholder-token", placeholder)
		}
	}
	return argv
}

func waitWGWithGrace(wg *sync.WaitGroup, grace time.Duration, onTimeout func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(grace):
		if onTimeout != nil {
			onTimeout()
		}
		<-done
	}
}

func launchSandboxExecd(ctx context.Context, spec execdLaunchSpec) (*proxy.ExecClient, func(), error) {
	if spec.existingSocket != "" {
		client, err := proxy.DialExecClient(ctx, spec.existingSocket, spec.backstop, spec.canary)
		if err != nil {
			return nil, nil, err
		}
		if _, err := client.Ping(ctx); err != nil {
			_ = client.Close()
			return nil, nil, err
		}
		return client, func() {}, nil
	}

	spillDir := firstNonEmpty(strings.TrimSpace(spec.spillDir), proxy.DefaultExecSpillDir)
	isDocker := spec.runner != nil && spec.runner.Name() == "docker"
	isExternalRunner := spec.runner != nil && spec.runner.Name() != "direct"

	// Mode B Docker/external-runner containment MUST fail closed (never silently fall back
	// to in-process host oap-execd) and uses stdio JSON-RPC over runner.Exec so zero extra
	// socket files touch proxySocket's :ro,z mount and graceful EOF teardown leaves containers
	// alive for post-turn VerifyScorer execution!
	if !spec.forceInProc && isExternalRunner {
		if spec.instance == nil {
			return nil, nil, security.InvalidInputError("vault sandbox runner requires active sandbox instance")
		}
		bin := strings.TrimSpace(spec.shimBinary)
		workDir := spec.workDir
		mcpSock := ""
		if isDocker {
			bin = "/opt/oap/oap"
			workDir = "/workspace"
			if spec.mcpSockPath != "" && spec.proxySocket != "" {
				mcpSock = "/run/oap-proxy/" + filepath.Base(spec.proxySocket)
			}
		} else {
			if bin == "" {
				return nil, nil, security.InvalidInputError("external sandbox runner requires shim binary path for oap-execd")
			}
			mcpSock = spec.mcpSockPath
		}

		stdinR, stdinW := io.Pipe()
		stdoutR, stdoutW := io.Pipe()
		agentCtx, agentCancel := context.WithCancel(context.Background())
		var agentWG sync.WaitGroup
		argv := buildExecdArgv(bin, "stdio", workDir, spec.maxTimeoutS, spillDir, mcpSock, spec.placeholder)

		agentWG.Add(1)
		go func() {
			defer agentWG.Done()
			defer func() {
				_ = stdoutW.Close()
				_ = stdinR.Close()
			}()
			_, _ = spec.runner.Exec(agentCtx, spec.instance, sandbox.ExecRequest{
				Argv:   argv,
				Stdin:  stdinR,
				Stdout: stdoutW,
			})
		}()

		client := proxy.NewStreamExecClient(stdoutR, stdinW, func() error {
			err1 := stdinW.Close()
			err2 := stdoutR.Close()
			if err1 != nil {
				return err1
			}
			return err2
		}, spec.backstop, spec.canary)

		cleanupAll := func() {
			_ = client.Close()
			waitWGWithGrace(&agentWG, 2*time.Second, agentCancel)
			agentCancel()
		}

		pingCtx, pingCancel := context.WithTimeout(ctx, execAgentConnectWait)
		defer pingCancel()
		if _, err := client.Ping(pingCtx); err != nil {
			cleanupAll()
			return nil, nil, err
		}
		return client, cleanupAll, nil
	}

	if !spec.forceInProc && spec.mode == domain.CraftTrustModeVaultSandbox && (spec.runner == nil || spec.instance == nil) {
		return nil, nil, security.InvalidInputError("vault sandbox mode requires sandbox runner and instance")
	}

	// Direct / local UDS transport: host listens on private 0600 UDS and oap-execd connects.
	dir, err := os.MkdirTemp("/tmp", "oap-execd-*")
	if err != nil {
		return nil, nil, security.InvalidInputError("cannot create execd socket directory")
	}
	hostSockPath := filepath.Join(dir, "execd.sock")
	execSrv, err := proxy.StartExecServer(hostSockPath, spec.backstop, spec.canary)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, err
	}

	agentCtx, agentCancel := context.WithCancel(context.Background())
	var agentWG sync.WaitGroup
	var clientRef *proxy.ExecClient
	cleanupAll := func() {
		if clientRef != nil {
			_ = clientRef.Close()
		}
		_ = execSrv.Close()
		waitWGWithGrace(&agentWG, 2*time.Second, agentCancel)
		agentCancel()
		_ = os.RemoveAll(dir)
	}

	if !spec.forceInProc && strings.TrimSpace(spec.shimBinary) != "" && spec.runner != nil && spec.instance != nil {
		argv := buildExecdArgv(spec.shimBinary, hostSockPath, spec.workDir, spec.maxTimeoutS, spillDir, spec.mcpSockPath, spec.placeholder)
		agentWG.Add(1)
		go func() {
			defer agentWG.Done()
			_, _ = spec.runner.Exec(agentCtx, spec.instance, sandbox.ExecRequest{Argv: argv})
		}()
	} else {
		agentWG.Add(1)
		go func() {
			defer agentWG.Done()
			_ = proxy.RunExecAgent(agentCtx, proxy.ExecAgentConfig{
				SocketPath: hostSockPath, WorkDir: spec.workDir, MaxCmdTimeoutSeconds: spec.maxTimeoutS,
				SpillDir: spillDir, MCPSockPath: spec.mcpSockPath, MCPBaseURL: spec.mcpBaseURL,
				PlaceholderToken: spec.placeholder, SelfBinary: spec.shimBinary, Backstop: spec.backstop, Canary: spec.canary,
			})
		}()
	}

	acceptCtx, acceptCancel := context.WithTimeout(ctx, execAgentConnectWait)
	defer acceptCancel()
	client, err := execSrv.AcceptClient(acceptCtx)
	if err != nil {
		cleanupAll()
		return nil, nil, err
	}
	clientRef = client
	if _, err := client.Ping(acceptCtx); err != nil {
		cleanupAll()
		return nil, nil, err
	}
	return client, cleanupAll, nil
}

type storeContextEditRecorder struct {
	store store.Store
}

func (r *storeContextEditRecorder) RecordEntry(ctx context.Context, sessionID string, kind domain.CraftEntryKind, payloadJSON string) (string, error) {
	_, found, err := r.store.GetCraftSession(ctx, sessionID)
	if err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	id, err := newNativeID("ent")
	if err != nil {
		return "", err
	}
	stored, err := r.store.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: id, SessionID: sessionID, Kind: kind, PayloadJSON: payloadJSON, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return "", err
	}
	return stored.ID, nil
}

func (r *storeContextEditRecorder) LoadBranch(ctx context.Context, sessionID string) ([]domain.CraftEntry, error) {
	_, found, err := r.store.GetCraftSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return r.store.GetCraftBranch(ctx, sessionID, "")
}

func (r *storeContextEditRecorder) RecordContextEdit(ctx context.Context, sessionID string, op harness.ContextEditOp) (string, error) {
	_, found, err := r.store.GetCraftSession(ctx, sessionID)
	if err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	id, err := newNativeID("ent")
	if err != nil {
		return "", err
	}
	body := map[string]string{"op": op.Op, "text": op.Summary}
	if op.ReplacementJSON != "" {
		body["replacement_json"] = op.ReplacementJSON
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", security.InvalidInputError("cannot encode context_edit payload")
	}
	stored, err := r.store.AppendCraftEntry(ctx, domain.CraftEntry{
		ID: id, SessionID: sessionID, Kind: domain.CraftEntryContextEdit,
		PayloadJSON: string(payload), ContextEditTargetID: op.EntryID, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return "", err
	}
	return stored.ID, nil
}

func newNativeID(prefix string) (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", security.InvalidInputError("cannot generate native entry id")
	}
	return prefix + "-" + hex.EncodeToString(b[:]), nil
}

// NativeAdapter implements harness.Adapter so oap bench compares --harness native
// head-to-head against exec, acp, and BYO harnesses on identical BaseCommit checkouts.
type NativeAdapter struct {
	cfg Config
}

// NewAdapter constructs a harness.Adapter registered under "native" for oap bench.
func NewAdapter(cfg Config) *NativeAdapter { return &NativeAdapter{cfg: cfg} }

// Name returns "native".
func (a *NativeAdapter) Name() string { return "native" }

// Start runs a single-turn native Host-Brain / Sandbox-Hands session inside cfg.Instance.
func (a *NativeAdapter) Start(ctx context.Context, cfg harness.StartConfig) (*harness.Session, error) {
	if cfg.Runner == nil || cfg.Instance == nil {
		return nil, security.InvalidInputError("native adapter requires sandbox runner and instance")
	}
	runCtx, cancel := context.WithCancel(ctx)
	sess, managed := harness.NewManagedSession(cfg, cancel)

	var proxySock, shimBin, placeholder, configPath string
	if cfg.Instance.Prepared != nil {
		proxySock = cfg.Instance.Prepared.ProxySocketPath
		shimBin = cfg.Instance.Prepared.ShimBinaryPath
		placeholder = cfg.Instance.Prepared.PlaceholderToken
	}

	filteredEnv := make([]string, 0, len(cfg.Env))
	for _, kv := range cfg.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			if k == "OAP_NATIVE_CONFIG_PATH" {
				configPath = v
				continue
			}
			filteredEnv = append(filteredEnv, kv)
		}
	}

	mode := domain.CraftTrustModeNativeLocal
	if proxySock != "" {
		mode = domain.CraftTrustModeVaultSandbox
	}

	ns, err := NewCraftHarness(a.cfg).OpenNative(ctx, harness.CraftOpenConfig{
		SessionID: cfg.RunID, Mode: mode, WorkDir: cfg.Instance.WorkDir,
		ProviderConfigPath: configPath, ProxySocket: proxySock, ShimBinary: shimBin, Placeholder: placeholder,
		Env: filteredEnv, Runner: cfg.Runner, Instance: cfg.Instance,
		Backstop: cfg.Backstop, Canary: cfg.Canary, OnPermission: cfg.OnPermission,
	})
	if err != nil {
		cancel()
		return nil, err
	}

	managed.SetHandlers(
		func(sendCtx context.Context, msg string) error { return ns.Steer(sendCtx, msg) },
		func(stopCtx context.Context) error {
			cancel()
			_ = ns.Interrupt(stopCtx)
			return ns.Close(stopCtx)
		},
	)

	go a.driveSession(runCtx, cancel, cfg.Prompt, ns, managed)
	return sess, nil
}

func (a *NativeAdapter) driveSession(runCtx context.Context, cancel context.CancelFunc, rawPrompt string, ns *NativeSession, managed *harness.ManagedSession) {
	defer cancel()
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range ns.Events() {
			if ev.Type == "session.exited" {
				continue
			}
			managed.Emit(ev)
		}
	}()

	prompt := firstNonEmpty(strings.TrimSpace(rawPrompt), "Complete the task in the current workspace.")
	res, runErr := ns.RunTurn(runCtx, harness.TurnInput{Prompt: prompt, Role: "user"})
	if !res.Usage.IsEmpty() {
		prov := ""
		if len(res.Usage.Providers) > 0 {
			prov = res.Usage.Providers[0]
		}
		managed.Emit(domain.Event{
			Type:    "usage.summary",
			Summary: "native host-brain inference usage recorded",
			Metadata: map[string]string{
				"requests":      fmt.Sprintf("%d", res.Usage.Requests),
				"input_tokens":  fmt.Sprintf("%d", res.Usage.InputTokens),
				"output_tokens": fmt.Sprintf("%d", res.Usage.OutputTokens),
				"estimated_usd": fmt.Sprintf("%.8f", res.Usage.EstimatedUSD),
				"provider":      prov,
				"model":         res.Usage.LastModel,
			},
		})
	}
	_ = ns.Close(context.WithoutCancel(runCtx))
	<-evDone

	if cErr := ns.getCanaryAbort(); cErr != nil {
		runErr = cErr
	}
	code := 0
	if runErr != nil || res.IsError {
		code = 1
	}
	if errors.Is(runErr, security.ErrCanaryLeak) {
		managed.TriggerCanaryAbort(runErr)
	}
	managed.Finish(code, runErr)
}

// SendInput forwards interactive steering messages to the running native session.
func (a *NativeAdapter) SendInput(ctx context.Context, sess *harness.Session, input string) error {
	return sess.SendInput(ctx, input)
}

// Events returns the host-monitored event channel for sess.
func (a *NativeAdapter) Events(sess *harness.Session) <-chan domain.Event { return sess.Events() }

// Stop cancels and tears down sess cleanly.
func (a *NativeAdapter) Stop(ctx context.Context, sess *harness.Session) error {
	return sess.Stop(ctx)
}
