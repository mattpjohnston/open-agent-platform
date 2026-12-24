package nativeagent

import (
	"context"
	"crypto/rand"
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
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const (
	defaultMaxStepsPerTurn = 64
	execAgentConnectWait   = 15 * time.Second
)

// Config configures the Host-Brain / Sandbox-Hands native reference harness.
type Config struct {
	Store                store.Store
	ProviderSpec         *ProviderSpec
	LookupEnv            func(string) string
	HTTPClient           *http.Client
	ExecAgentSocketPath  string // optional pre-started standalone oap-execd socket
	MaxCmdTimeoutSeconds int
	SpillDir             string
	MCPSockPath          string
	MCPBaseURL           string
	ContextWindowTokens  int
	ReserveTokens        int
	MaxStepsPerTurn      int
	CacheKeepaliveEvery  time.Duration
	CacheKeepaliveHook   func(context.Context) error
	DiffStatProvider     func(context.Context) (added int, deleted int)
	VerifyStatusProvider func() string
	ForceInProcessExecd  bool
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
		Protocols:         []string{"native-host-brain", "oap-execd"},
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

	requestedProfile := cfg.Profile
	if requestedProfile == "" && strings.TrimSpace(envMap["OAP_NATIVE_PROFILE"]) != "" {
		parsedProf, perr := domain.ParseNativeProfile(envMap["OAP_NATIVE_PROFILE"])
		if perr != nil {
			return nil, security.InvalidInputError("invalid OAP_NATIVE_PROFILE")
		}
		requestedProfile = parsedProf
	}
	activeProfile := ResolveProfile(requestedProfile, spec.Model)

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
		ctxWindow = DefaultContextWindow(activeProfile, spec.Model)
	}
	reserveTok := h.cfg.ReserveTokens
	if reserveTok <= 0 {
		reserveTok = defaultAssistedReserveTokens
	}
	maxSteps := h.cfg.MaxStepsPerTurn
	if maxSteps <= 0 {
		maxSteps = defaultMaxStepsPerTurn
	}

	meter := NewMeterState(cfg.SessionID, ctxWindow, pricingEst, func(ev domain.Event) { managed.Emit(ev) })
	if h.cfg.CacheKeepaliveEvery > 0 && h.cfg.CacheKeepaliveHook != nil {
		meter.StartIdleKeepalive(h.cfg.CacheKeepaliveEvery, h.cfg.CacheKeepaliveHook)
	}

	ns := &NativeSession{
		sessionID:      cfg.SessionID,
		nativeID:       "native-" + cfg.SessionID,
		cfg:            cfg,
		harnessCfg:     h.cfg,
		launchSpec:     launchSpec,
		profile:        activeProfile,
		systemPrompt:   BuildSystemPrompt(activeProfile, hasMCP, cfg.ReadOnly),
		tools:          ToolDefsForProfile(activeProfile, cfg.ReadOnly),
		ctxWindow:      ctxWindow,
		reserveTokens:  reserveTok,
		maxSteps:       maxSteps,
		providerSpec:   spec,
		providerClient: provClient,
		execClient:     execClient,
		stopExecd:      stopExecd,
		transcript:     transcript,
		meter:          meter,
		baseSess:       baseSess,
		managed:        managed,
		sessCtx:        sessCtx,
		sessCancel:     sessCancel,
		backstop:       backstop,
		canary:         cfg.Canary,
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
		return spec, nil
	}
	spec, err := ResolveProviderSpec(provName, modelName, configPath, lookupEnv)
	if err != nil {
		return ProviderSpec{}, err
	}
	if h.cfg.HTTPClient != nil && spec.HTTPClient == nil {
		spec.HTTPClient = h.cfg.HTTPClient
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

// NativeSession drives one Host-Brain / Sandbox-Hands interactive or benchmark session.
type NativeSession struct {
	sessionID     string
	nativeID      string
	cfg           harness.CraftOpenConfig
	harnessCfg    Config
	launchSpec    execdLaunchSpec
	profile       domain.NativeProfile
	systemPrompt  string // frozen at session open for prefix cache stability
	tools         []ToolDef
	ctxWindow     int
	reserveTokens int
	maxSteps      int

	mu             sync.Mutex
	providerSpec   ProviderSpec
	providerClient *ProviderClient
	execClient     *proxy.ExecClient
	stopExecd      func()
	transcript     *Transcript
	meter          *MeterState
	baseSess       *harness.Session
	managed        *harness.ManagedSession
	sessCtx        context.Context
	sessCancel     context.CancelFunc
	turnCancel     context.CancelFunc
	steered        []string
	queued         []string
	closed         bool
	closeOnce      sync.Once
	backstop       *security.SecretBackstop
	canary         *security.Canary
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

// RunTurn executes one full Host-Brain / Sandbox-Hands agent turn until the model finishes
// without pending tool calls.
func (s *NativeSession) RunTurn(ctx context.Context, input harness.TurnInput) (harness.TurnResult, error) {
	if err := s.checkOutboundText(input.Prompt); err != nil {
		return harness.TurnResult{IsError: true}, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return harness.TurnResult{IsError: true}, security.InvalidInputError("native session is closed")
	}
	queued := append([]string(nil), s.queued...)
	s.queued = nil
	turnCtx, turnCancel := context.WithCancel(ctx)
	s.turnCancel = turnCancel
	s.mu.Unlock()

	defer func() {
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
		return harness.TurnResult{IsError: true}, err
	}

	var (
		totalUsage       domain.UsageSummary
		totalToolCalls   int
		lastAssistantTxt string
		lastStopReason   string
		lastEditSnap     *ContextEditSnapshot
	)
	defer func() {
		if lastEditSnap != nil {
			s.transcript.RollbackContextEdits(*lastEditSnap)
		}
	}()

	for step := 0; step < s.maxSteps; step++ {
		if turnCtx.Err() != nil {
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "interrupted", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, turnCtx.Err()
		}

		s.mu.Lock()
		steered := append([]string(nil), s.steered...)
		s.steered = nil
		provClient, provSpec := s.providerClient, s.providerSpec
		s.mu.Unlock()

		for _, msg := range steered {
			if _, err := s.transcript.Append(turnCtx, domain.CraftEntryUser, TranscriptEntry{Role: "user", Text: "[steer] " + msg}); err != nil {
				return harness.TurnResult{IsError: true}, err
			}
		}

		if s.profile == domain.NativeProfileAssisted {
			if comp := s.transcript.CompactAssisted(s.ctxWindow, s.reserveTokens); comp.Applied {
				s.meter.EmitCompactionCost(comp)
			}
		}

		resp, err := s.dispatchProviderStep(turnCtx, provClient, provSpec, lastEditSnap)
		if err != nil {
			if lastEditSnap != nil {
				s.transcript.RollbackContextEdits(*lastEditSnap)
				lastEditSnap = nil
			}
			if errors.Is(err, security.ErrCanaryLeak) {
				s.managed.TriggerCanaryAbort(err)
			}
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "error", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, err
		}
		// Provider accepted the projected payload: commit staged context_edit rows to host SQLite.
		if cerr := s.transcript.CommitContextEdits(turnCtx); cerr != nil {
			return harness.TurnResult{
				NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
				StopReason: "error", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
			}, cerr
		}
		lastEditSnap = nil
		if resp.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "provider response redacted: secret pattern detected"})
		}

		usd := s.meter.RecordProviderUsage(provSpec.Name, provSpec.Model, resp.Usage)
		totalUsage.Add(domain.UsageSummary{
			Requests: 1, InputTokens: resp.Usage.InputTokens, OutputTokens: resp.Usage.OutputTokens,
			EstimatedUSD: usd, Providers: []string{provSpec.Name}, LastModel: provSpec.Model,
		})
		lastAssistantTxt, lastStopReason = resp.AssistantText, resp.StopReason

		if _, err := s.transcript.Append(turnCtx, domain.CraftEntryAssistant, TranscriptEntry{
			Role: "assistant", Text: resp.AssistantText, ToolCalls: resp.ToolCalls,
			ProviderOrigin: provSpec.Name, ModelOrigin: provSpec.Model, ReasoningBlocks: resp.ReasoningBlocks,
		}); err != nil {
			return harness.TurnResult{IsError: true}, err
		}

		if len(resp.ToolCalls) == 0 {
			if resp.AssistantText != "" {
				s.managed.Emit(domain.Event{Type: "agent.message", Summary: resp.AssistantText})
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

		for tcIdx, tc := range resp.ToolCalls {
			totalToolCalls++
			toolOut, isToolErr, editSnap, fatalErr := s.executeToolCall(turnCtx, tc)
			if fatalErr != nil {
				if errors.Is(fatalErr, security.ErrCanaryLeak) {
					s.managed.TriggerCanaryAbort(fatalErr)
				}
				// If interrupted mid-tool-call, record synthetic interrupted tool_result entries
				// for this and all remaining calls so subsequent turns never see orphaned tool_use.
				if errors.Is(fatalErr, context.Canceled) || errors.Is(fatalErr, context.DeadlineExceeded) {
					pairCtx, pairCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
					for _, remTC := range resp.ToolCalls[tcIdx:] {
						_, _ = s.transcript.Append(pairCtx, domain.CraftEntryToolResult, TranscriptEntry{
							Role: "tool_result", ToolCallID: remTC.ID, ToolName: remTC.Name,
							Text: "[interrupted by operator]", IsToolError: true,
						})
					}
					pairCancel()
				}
				return harness.TurnResult{
					NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
					StopReason: "blocked", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
				}, fatalErr
			}
			if editSnap != nil && lastEditSnap == nil {
				lastEditSnap = editSnap
			}
			if s.harnessCfg.DiffStatProvider != nil {
				a, d := s.harnessCfg.DiffStatProvider(turnCtx)
				s.meter.UpdateDiffStat(a, d)
			}
			if s.harnessCfg.VerifyStatusProvider != nil {
				s.meter.UpdateVerifyStatus(s.harnessCfg.VerifyStatusProvider())
			}

			storedEntry, aerr := s.transcript.Append(turnCtx, domain.CraftEntryToolResult, TranscriptEntry{
				Role: "tool_result", ToolCallID: tc.ID, ToolName: tc.Name, Text: toolOut, IsToolError: isToolErr,
			})
			if aerr != nil {
				return harness.TurnResult{IsError: true}, aerr
			}
			meterLine := s.meter.FormatLine(s.ProjectedTokens())
			s.transcript.setObservationText(storedEntry.ID, fmt.Sprintf("[entry_id=%s]\n%s\n%s", storedEntry.ID, toolOut, meterLine))

			s.managed.Emit(domain.Event{
				Type:     "tool.result",
				Summary:  fmt.Sprintf("tool %s completed (entry_id=%s)", tc.Name, storedEntry.ID),
				Metadata: map[string]string{"tool": tc.Name, "entry_id": storedEntry.ID, "error": fmt.Sprintf("%t", isToolErr)},
			})
		}
	}

	return harness.TurnResult{
		NativeSessionID: s.nativeID, AssistantText: lastAssistantTxt,
		StopReason: "max_steps", ToolCalls: totalToolCalls, Usage: totalUsage, IsError: true,
	}, security.PluginFailedError("native turn exceeded maximum step limit")
}

func (s *NativeSession) dispatchProviderStep(ctx context.Context, client *ProviderClient, spec ProviderSpec, editSnap *ContextEditSnapshot) (ProviderTurnResponse, error) {
	proj := s.transcript.ProjectForModel(spec.Name, spec.Model)
	if proj.ReasoningBlocksDropped > 0 {
		s.meter.EmitReasoningDrop("foreign", spec.Name, spec.Model, proj.ReasoningBlocksDropped)
	}
	onDelta := func(delta string) { s.managed.Emit(domain.Event{Type: "agent.delta", Summary: delta}) }
	resp, err := client.StreamTurn(ctx, ProviderTurnRequest{
		SessionID: s.sessionID, SystemPrompt: s.systemPrompt, Tools: s.tools, Messages: proj.Messages, OnTextDelta: onDelta,
	})
	var structErr *ProviderStructuralError
	if errors.As(err, &structErr) && editSnap != nil {
		s.transcript.RollbackContextEdits(*editSnap)
		s.managed.Emit(domain.Event{Type: "context_edit.rollback", Summary: "rolled back invalid context_edit projection after provider 4xx"})
		proj = s.transcript.ProjectForModel(spec.Name, spec.Model)
		return client.StreamTurn(ctx, ProviderTurnRequest{
			SessionID: s.sessionID, SystemPrompt: s.systemPrompt, Tools: s.tools, Messages: proj.Messages, OnTextDelta: onDelta,
		})
	}
	return resp, err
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

func (s *NativeSession) executeToolCall(ctx context.Context, tc ToolCall) (output string, isToolErr bool, editSnap *ContextEditSnapshot, fatalErr error) {
	s.managed.Emit(domain.Event{
		Type: "tool.call", Summary: "tool call: " + tc.Name,
		Metadata: map[string]string{"tool": tc.Name, "call_id": tc.ID},
	})
	if !s.isToolAllowed(tc.Name) {
		return fmt.Sprintf("tool %q is not enabled in %s profile", tc.Name, s.profile), true, nil, nil
	}

	// Host-owned append-only context_edit NEVER crosses the UDS boundary into oap-execd.
	if tc.Name == "context_edit" {
		var params struct {
			Ops []harness.ContextEditOp `json:"ops"`
		}
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid context_edit arguments", true, nil, nil
		}
		snap := s.transcript.SnapshotContextEdits()
		applied, err := s.transcript.ApplyContextEdits(ctx, params.Ops)
		if err != nil {
			msg, ferr := classifyToolErr("context_edit rejected", err)
			return msg, true, nil, ferr
		}
		return fmt.Sprintf("applied %d host-owned context_edit op(s); immutable raw history preserved", len(applied)), false, &snap, nil
	}

	if s.cfg.ReadOnly && tc.Name != "read" {
		return "permission denied: read-only session blocks tool execution", true, nil, nil
	}
	if s.cfg.OnPermission != nil {
		dec, perr := s.cfg.OnPermission(ctx, buildPermissionRequest(tc))
		if perr != nil {
			msg, ferr := classifyToolErr("permission denied by host hook", perr)
			return msg, true, nil, ferr
		}
		if !dec.Allow {
			return "permission denied: " + firstNonEmpty(strings.TrimSpace(dec.Reason), "denied by host policy"), true, nil, nil
		}
	}

	execClient, err := s.ensureExecClient(ctx)
	if err != nil {
		msg, ferr := classifyToolErr("exec-agent unavailable", err)
		return msg, true, nil, ferr
	}

	switch tc.Name {
	case "bash":
		var params proxy.ExecBashParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid bash arguments", true, nil, nil
		}
		params.CallID = tc.ID
		res, err := execClient.Bash(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("bash execution error", err)
			return msg, true, nil, ferr
		}
		if res.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "bash tool output redacted: secret pattern detected"})
		}
		hdr := fmt.Sprintf("exit_code=%d duration_ms=%d timeout_s=%d", res.ExitCode, res.DurationMS, res.EffectiveTimeoutS)
		if res.TimedOut {
			hdr += " timed_out=true"
		}
		if res.TimeoutClamped {
			hdr += " timeout_clamped=true"
		}
		if res.Truncated && res.SpillPath != "" {
			hdr += " spill_path=" + res.SpillPath
		}
		return hdr + "\n" + res.Output, res.ExitCode != 0, nil, nil

	case "read":
		var params proxy.ExecReadParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid read arguments", true, nil, nil
		}
		res, err := execClient.Read(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("read error", err)
			return msg, true, nil, ferr
		}
		if res.Redacted {
			s.managed.Emit(domain.Event{Type: "security.redacted", Summary: "read tool output redacted: secret pattern detected"})
		}
		return fmt.Sprintf("file=%s lines=%d..%d/%d\n%s", res.Path, res.StartLine, res.EndLine, res.TotalLines, res.Content), false, nil, nil

	case "write":
		var params proxy.ExecWriteParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid write arguments", true, nil, nil
		}
		res, err := execClient.Write(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("write error", err)
			return msg, true, nil, ferr
		}
		return fmt.Sprintf("wrote %d bytes to %s", res.BytesWritten, res.Path), false, nil, nil

	case "apply_patch":
		var params proxy.ExecApplyPatchParams
		if !decodeJSON(tc.Arguments, &params) {
			return "invalid apply_patch arguments", true, nil, nil
		}
		res, err := execClient.ApplyPatch(ctx, params)
		if err != nil {
			msg, ferr := classifyToolErr("apply_patch error", err)
			return msg, true, nil, ferr
		}
		return fmt.Sprintf("patched %d file(s) (%s), hunks=%d", len(res.FilesPatched), strings.Join(res.FilesPatched, ","), res.HunksApplied), false, nil, nil

	default:
		return "unsupported tool", true, nil, nil
	}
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
			// Close pipes first so oap-execd exits cleanly on EOF without triggering
			// DockerRunner.Exec's ctx-cancel SIGKILL against the container!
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
	payload, err := json.Marshal(map[string]string{"op": op.Op, "text": op.Summary})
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
