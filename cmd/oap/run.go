package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

type runOptions struct {
	repoDir          string
	repos            []string
	serverURL        string
	tokenEnv         string
	labels           []string
	requiredLabels   []string
	runnerName       string
	runnerCmd        []string
	harnessName      string
	role             string
	excludeFamily    string
	prompt           string
	image            string
	dockerfile       string
	verifyCmd        string
	stateDir         string
	configPath       string
	choreMode        bool
	maxDuration      time.Duration
	maxRequests      int
	maxSpendUSD      float64
	placeholderToken string
	keepSandbox      bool
	otlpEndpoint     string
	resourceCeilings resourceCeilingFlags
}

type runResultInfo struct {
	RunID           string                  `json:"run_id"`
	Mode            domain.RunMode          `json:"mode"`
	Status          domain.RunStatus        `json:"status"`
	Runner          string                  `json:"runner"`
	Harness         string                  `json:"harness"`
	ExitCode        int                     `json:"exit_code"`
	DiffBytes       int                     `json:"diff_bytes"`
	Summary         string                  `json:"summary"`
	Usage           *domain.UsageSummary    `json:"usage,omitempty"`
	RoutingDecision *domain.RoutingDecision `json:"routing_decision,omitempty"`
}

func newRunCmd(rootOpts *rootOptions) *cobra.Command {
	var opts runOptions
	cmd := &cobra.Command{
		Use:   "run [flags] [-- <command...>]",
		Short: "Execute an agent or command inside a credential-free sandbox",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runExecuteCmd(cmd, rootOpts, opts, args)
		},
	}

	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&opts.repoDir, "repo", ".", "target git repository path")
	cmd.Flags().StringSliceVar(&opts.repos, "repos", nil, "multiple target repositories for fleet fan-out")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional control plane server URL to enqueue remote runs")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional env var holding control API bearer token")
	cmd.Flags().StringSliceVar(&opts.labels, "label", nil, "run metadata label in key=value format")
	cmd.Flags().StringSliceVar(&opts.requiredLabels, "required-label", nil, "required worker label in key=value format")
	cmd.Flags().StringVar(&opts.runnerName, "runner", "docker", "sandbox runner backend (docker|direct|command)")
	cmd.Flags().StringArrayVar(&opts.runnerCmd, "runner-cmd", nil, "plugin command argv when --runner=command")
	cmd.Flags().StringVar(&opts.harnessName, "harness", "", "harness adapter (exec|acp; overrides .oap.yaml)")
	cmd.Flags().StringVar(&opts.role, "role", "", "optional role routing key (e.g. author, reviewer, planner, chore)")
	cmd.Flags().StringVar(&opts.excludeFamily, "exclude-family", "", "optional model family to exclude when --role is set")
	cmd.Flags().StringVar(&opts.prompt, "prompt", "", "initial task prompt for the agent")
	cmd.Flags().StringVar(&opts.image, "image", "", "container image override (overrides .oap.yaml)")
	cmd.Flags().StringVar(&opts.dockerfile, "dockerfile", "", "Dockerfile path relative to repo (overrides .oap.yaml)")
	cmd.Flags().StringVar(&opts.verifyCmd, "verify", "", "post-run verification command inside sandbox")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.configPath, "config", "", "path to host oap.yaml proxy configuration")
	cmd.Flags().BoolVar(&opts.choreMode, "chore-mode", false, "enable unattended chore-mode circuit breakers")
	cmd.Flags().DurationVar(&opts.maxDuration, "max-duration", 0, "chore-mode wall duration limit")
	cmd.Flags().IntVar(&opts.maxRequests, "max-requests", 0, "chore-mode request count limit")
	cmd.Flags().Float64Var(&opts.maxSpendUSD, "max-spend-usd", 0, "chore-mode estimated USD spend cap")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "container placeholder bearer/key token")
	cmd.Flags().BoolVar(&opts.keepSandbox, "keep-sandbox", false, "keep sandbox container/workspace after run completes")
	cmd.Flags().StringVar(&opts.otlpEndpoint, "otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace endpoint (defaults to OAP_OTLP_ENDPOINT)")
	bindResourceCeilingFlags(cmd, &opts.resourceCeilings)

	return cmd
}

func runExecuteCmd(cmd *cobra.Command, rootOpts *rootOptions, opts runOptions, args []string) error {
	if strings.TrimSpace(opts.serverURL) != "" {
		return runRemoteFleetCmd(cmd, rootOpts, opts, args)
	}
	if len(opts.repos) > 0 {
		if len(opts.repos) > control.MaxFanOutRepos {
			return security.InvalidInputError("fleet --repos exceeds maximum batch size")
		}
		for _, repo := range opts.repos {
			perRepoOpts := opts
			perRepoOpts.repos = nil
			perRepoOpts.repoDir = repo
			if err := runSingleRepoCmd(cmd, rootOpts, perRepoOpts, args); err != nil {
				return err
			}
		}
		return nil
	}
	return runSingleRepoCmd(cmd, rootOpts, opts, args)
}

func runRemoteFleetCmd(cmd *cobra.Command, rootOpts *rootOptions, opts runOptions, args []string) error {
	if hasAnyResourceCeilingFlags(cmd) {
		return security.InvalidInputError("host resource ceiling flags apply to local runs and workers, not remote --server submissions")
	}
	if cmd.Flags().Changed("max-duration") || cmd.Flags().Changed("max-requests") || cmd.Flags().Changed("max-spend-usd") {
		return security.InvalidInputError("chore limit flags (--max-duration, --max-requests, --max-spend-usd) apply to local runs and workers, not remote --server submissions")
	}
	if cmd.Flags().Changed("config") {
		return security.InvalidInputError("--config applies to local runs and workers, not remote --server submissions")
	}
	token, err := readOptionalEnvToken(opts.tokenEnv)
	if err != nil {
		return err
	}
	labelMap, err := parseKeyValuePairs(opts.labels)
	if err != nil {
		return err
	}
	reqLabelMap, err := parseKeyValuePairs(opts.requiredLabels)
	if err != nil {
		return err
	}

	targets := opts.repos
	if len(targets) == 0 {
		targets = []string{opts.repoDir}
	}
	mode := domain.RunModeCraft
	if opts.choreMode {
		mode = domain.RunModeChore
	}
	harnessName := strings.TrimSpace(opts.harnessName)
	if harnessName == "" && strings.TrimSpace(opts.role) == "" {
		harnessName = "exec"
	}

	payload := control.FanOutRequest{
		Repos:          targets,
		Mode:           mode,
		Harness:        harnessName,
		Role:           strings.TrimSpace(opts.role),
		ExcludeFamily:  strings.TrimSpace(opts.excludeFamily),
		Command:        args,
		Prompt:         opts.prompt,
		RequiredLabels: reqLabelMap,
		Labels:         labelMap,
		TriggerSource:  "cli",
	}
	var out struct {
		RunID   string       `json:"run_id,omitempty"`
		BatchID string       `json:"batch_id,omitempty"`
		Runs    []domain.Run `json:"runs"`
	}
	if err := doControlRequest(cmd.Context(), opts.serverURL, token, "POST", "/api/v1/runs", payload, &out); err != nil {
		return err
	}
	if len(out.Runs) == 1 && out.RunID == "" {
		out.RunID = out.Runs[0].ID
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), out)
	}
	if out.BatchID != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "submitted fleet batch %s (%d runs)\n", out.BatchID, len(out.Runs))
		return nil
	}
	if len(out.Runs) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "submitted run %s\n", out.Runs[0].ID)
	}
	return nil
}

func runSingleRepoCmd(cmd *cobra.Command, rootOpts *rootOptions, opts runOptions, args []string) error {
	backstop := security.NewSecretBackstop()
	canary, err := security.GenerateCanary()
	if err != nil {
		return err
	}

	resolved, err := resolveRunSetup(cmd, opts, backstop)
	if err != nil {
		return err
	}

	otlpEndpoint := strings.TrimSpace(opts.otlpEndpoint)
	if otlpEndpoint == "" {
		otlpEndpoint = strings.TrimSpace(os.Getenv("OAP_OTLP_ENDPOINT"))
	}
	var otlpExp *telemetry.OTLPExporter
	if otlpEndpoint != "" {
		otlpExp, err = telemetry.NewOTLPExporter(telemetry.OTLPConfig{
			Endpoint:    otlpEndpoint,
			ServiceName: "oap-cli",
			Backstop:    backstop,
			Canary:      canary,
		})
		if err != nil {
			return err
		}
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = otlpExp.Shutdown(shutCtx)
			if dropped := otlpExp.DropCount(); dropped > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[telemetry] dropped %d OTLP spans\n", dropped)
			}
		}()
	}

	st, err := store.OpenSQLite(resolved.stateDir, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	runID, err := generateRunID()
	if err != nil {
		return err
	}

	if strings.TrimSpace(opts.excludeFamily) != "" && strings.TrimSpace(opts.role) == "" {
		return security.InvalidInputError("run --exclude-family requires --role")
	}

	var routingDecision *domain.RoutingDecision
	if strings.TrimSpace(opts.role) != "" {
		hReg := harness.DefaultRegistry()
		roleRouter, rerr := buildRunRouterForCLI(opts.configPath, st, backstop, func(_ context.Context, hName string) bool {
			_, ok := hReg.Get(hName)
			return ok
		})
		if rerr != nil {
			return rerr
		}
		var excl domain.ModelFamily
		if opts.excludeFamily != "" {
			parsedExcl, perr := domain.ParseModelFamily(opts.excludeFamily)
			if perr != nil {
				return security.InvalidInputError("invalid --exclude-family value")
			}
			excl = parsedExcl
		}
		manualHarness := ""
		if cmd.Flags().Changed("harness") {
			manualHarness = strings.TrimSpace(opts.harnessName)
		}
		dec, derr := roleRouter.Resolve(cmd.Context(), routing.ResolveRequest{
			Role:          opts.role,
			Mode:          resolved.mode,
			TrustMode:     domain.CraftTrustModeVaultSandbox,
			RunID:         runID,
			ExcludeFamily: excl,
			ManualHarness: manualHarness,
		})
		if derr != nil {
			return derr
		}
		defer func(cid string) {
			_ = roleRouter.ReleaseClaim(context.Background(), cid)
		}(dec.ClaimID)
		adapter, ok := hReg.Get(dec.Selected.Harness)
		if !ok {
			return security.InvalidInputError("routed harness adapter is not supported by oap run")
		}
		if resolved.runner.Name() == "command" && adapter.Name() == "acp" {
			return security.InvalidInputError("--runner command does not support interactive --harness acp")
		}
		resolved.adapter = adapter
		decCopy := dec
		routingDecision = &decCopy
	}

	now := time.Now().UTC()
	runRec := domain.Run{
		ID:              runID,
		Mode:            resolved.mode,
		Status:          domain.RunStatusPending,
		Repo:            resolved.absRepo,
		Harness:         resolved.adapter.Name(),
		Runner:          resolved.runner.Name(),
		RoutingDecision: routingDecision,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := st.CreateRun(context.Background(), runRec); err != nil {
		return err
	}

	var (
		seqMu                sync.Mutex
		nextSeq              int64
		appendErr            error
		eventSecurityBlocked bool
	)
	recordEvent := func(ev domain.Event) {
		seqMu.Lock()
		nextSeq++
		seq := nextSeq
		ev.RunID = runID
		ev.Seq = seq
		ev.ID = fmt.Sprintf("%s-%d", runID, seq)
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		err := st.AppendEvent(context.Background(), ev)
		if err != nil {
			if appendErr == nil {
				appendErr = err
			}
			if isSecurityFailure(err) {
				eventSecurityBlocked = true
			}
		}
		seqMu.Unlock()
	}

	if routingDecision != nil {
		recordEvent(domain.Event{
			Type:    "routing.selected",
			Summary: fmt.Sprintf("routed role=%s choice=%s harness=%s pace=%s", routingDecision.Role, routingDecision.Selected.ID, routingDecision.Selected.Harness, routingDecision.PaceStatus),
			Metadata: map[string]string{
				"role":        routingDecision.Role,
				"choice_id":   routingDecision.Selected.ID,
				"harness":     routingDecision.Selected.Harness,
				"family":      string(routingDecision.Selected.EffectiveModelFamily()),
				"pace_status": string(routingDecision.PaceStatus),
			},
		})
	}

	var (
		usageMu      sync.Mutex
		cachedUsage  domain.UsageSummary
		closeProxyFn func() domain.UsageSummary
	)
	collectProxyUsage := func() domain.UsageSummary {
		usageMu.Lock()
		fn := closeProxyFn
		usageMu.Unlock()
		if fn != nil {
			u := fn()
			usageMu.Lock()
			cachedUsage = u
			usageMu.Unlock()
			return u
		}
		usageMu.Lock()
		defer usageMu.Unlock()
		return cachedUsage
	}

	finalizeFailure := func(status domain.RunStatus, summary string, retErr error) error {
		usage := collectProxyUsage()
		if !usage.IsEmpty() {
			uCopy := usage
			runRec.Usage = &uCopy
		}
		if !runRec.Status.IsTerminal() {
			if terr := runRec.TransitionTo(status, time.Now().UTC()); terr != nil {
				runRec.Status = status
				runRec.UpdatedAt = time.Now().UTC()
			}
		}
		runRec.ExitCode = 1
		runRec.Summary = summary
		_ = st.UpdateRun(context.Background(), runRec)
		if otlpExp != nil {
			prov, model, inTok, outTok := usageTelemetryFields(runRec.Usage)
			otlpExp.RecordSpan(telemetry.GenAIRunSpan(runRec, telemetry.NewTraceID(), "", prov, model, inTok, outTok, "", "", domain.VerdictFail, nil))
			_ = otlpExp.Flush(context.Background())
		}
		return finishRunOutput(cmd, rootOpts, runRec, 0, retErr)
	}

	if baseCommit, ok := detectHeadCommit(cmd.Context(), resolved.absRepo); ok {
		snap := domain.RunSnapshot{
			RunID:      runID,
			Repo:       resolved.absRepo,
			BaseCommit: baseCommit,
			Mode:       resolved.mode,
			Harness:    resolved.adapter.Name(),
			Runner:     resolved.runner.Name(),
			Command:    append([]string(nil), args...),
			Prompt:     opts.prompt,
			VerifyCmd:  resolved.verifyCmd,
			RepoConfig: resolved.repoCfg,
			RecordedAt: now,
		}
		if snapErr := st.SaveSnapshot(context.Background(), snap); snapErr != nil {
			if isSecurityFailure(snapErr) {
				recordEvent(domain.Event{Type: "security.blocked", Summary: "run configuration blocked by host security policy"})
				return finalizeFailure(domain.RunStatusBlocked, "run configuration blocked by host security policy", snapErr)
			}
			recordEvent(domain.Event{Type: "run.failed", Summary: "snapshot persistence failed"})
			return finalizeFailure(domain.RunStatusFailed, "snapshot persistence failed", snapErr)
		}
	} else if !rootOpts.jsonOutput {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "[snapshot] skipped: source repo has no HEAD commit")
	}

	sigCtx, stopSig := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()

	auditPath := filepath.Join(resolved.stateDir, "runs", runID, "audit.jsonl")
	sockPath, _, _, _, stopProxy, err := startRunProxy(sigCtx, opts, resolved, auditPath, backstop, canary, newMCPPromptBroker(st), resolved.stateDir, runID)
	if err != nil {
		recordEvent(domain.Event{Type: "run.failed", Summary: "proxy startup failed"})
		return finalizeFailure(domain.RunStatusFailed, "proxy startup failed", err)
	}
	var (
		stopProxyOnce sync.Once
		proxyUsage    domain.UsageSummary
	)
	closeProxy := func() domain.UsageSummary {
		stopProxyOnce.Do(func() {
			proxyUsage = stopProxy()
		})
		return proxyUsage
	}
	usageMu.Lock()
	closeProxyFn = closeProxy
	usageMu.Unlock()
	defer func() { _ = closeProxy() }()

	runCtx := sigCtx
	cancelRun := func() {}
	if opts.choreMode && opts.maxDuration > 0 {
		runCtx, cancelRun = context.WithTimeout(sigCtx, opts.maxDuration)
	}
	defer cancelRun()

	spec := sandbox.SandboxSpec{
		RunID:            runID,
		RepoDir:          resolved.absRepo,
		RepoConfig:       resolved.repoCfg,
		ResourceCeilings: resolved.hostCeilings,
		ProxySocketPath:  sockPath,
		ShimBinaryPath:   resolved.shimBin,
		PlaceholderToken: opts.placeholderToken,
		WorkRoot:         filepath.Join(resolved.stateDir, "sandboxes"),
		Backstop:         backstop,
		Canary:           canary,
	}

	prepEnv, err := resolved.runner.Prepare(runCtx, spec)
	if err != nil {
		recordEvent(domain.Event{Type: "run.failed", Summary: "sandbox prepare failed"})
		return finalizeFailure(domain.RunStatusFailed, "sandbox prepare failed", err)
	}
	effectiveCaps, err := domain.TightenSandboxResourceCaps(resolved.effectiveCaps, prepEnv.ResourceCaps)
	if err != nil {
		recordEvent(domain.Event{Type: "run.failed", Summary: "invalid prepared resource caps"})
		return finalizeFailure(domain.RunStatusFailed, "invalid prepared resource caps", err)
	}

	inst, err := resolved.runner.Start(runCtx, prepEnv)
	if err != nil {
		recordEvent(domain.Event{Type: "run.failed", Summary: "sandbox start failed"})
		return finalizeFailure(domain.RunStatusFailed, "sandbox start failed", err)
	}
	defer func() {
		if !opts.keepSandbox {
			_ = resolved.runner.Destroy(context.Background(), inst)
		}
	}()

	if err := runRec.TransitionTo(domain.RunStatusRunning, time.Now().UTC()); err != nil {
		return err
	}
	if err := st.UpdateRun(context.Background(), runRec); err != nil {
		return err
	}

	sess, err := resolved.adapter.Start(runCtx, harness.StartConfig{
		RunID:    runID,
		Runner:   resolved.runner,
		Instance: inst,
		Command:  args,
		Prompt:   opts.prompt,
		Backstop: backstop,
		Canary:   canary,
	})
	if err != nil {
		status := domain.RunStatusFailed
		if isSecurityFailure(err) {
			status = domain.RunStatusBlocked
			recordEvent(domain.Event{Type: "security.blocked", Summary: "session blocked by host security policy"})
		} else {
			recordEvent(domain.Event{Type: "run.failed", Summary: "harness startup failed"})
		}
		return finalizeFailure(status, "harness startup failed", err)
	}

	watchDone := make(chan struct{})
	stopWatchDone := make(chan struct{})
	go func() {
		defer close(stopWatchDone)
		select {
		case <-runCtx.Done():
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = resolved.adapter.Stop(stopCtx, sess)
			stopCancel()
		case <-watchDone:
		}
	}()

	exitCode, sessErr := drainHarnessSession(cmd, rootOpts, resolved.adapter, sess, recordEvent)
	close(watchDone)
	<-stopWatchDone

	seqMu.Lock()
	preVerifyBlocked := eventSecurityBlocked
	seqMu.Unlock()

	// Capture the agent's diff and pre-verification integrity fingerprint inside one quiesced
	// window before running verify so untracked test/build side effects never pollute the patch,
	// while failing closed if background processes or verify mutate protected files or violate hygiene.
	var (
		patch                []byte
		verifyState          *sandbox.VerifyIntegrityState
		diffErr              error
		verifyFailureSummary string
	)
	willVerify := !preVerifyBlocked && sessErr == nil && exitCode == 0 && runCtx.Err() == nil && strings.TrimSpace(resolved.verifyCmd) != ""
	if !preVerifyBlocked && !isSecurityFailure(sessErr) {
		patch, verifyState, diffErr = sandbox.ExtractDiffAndCaptureVerifyIntegrity(context.Background(), resolved.runner, inst, willVerify)
	}
	if willVerify && diffErr == nil {
		vCode, vErr := runSandboxVerify(runCtx, cmd, rootOpts, resolved.runner, inst, runID, resolved.verifyCmd, effectiveCaps.VerifyTimeout, backstop, canary, recordEvent)
		if vErr != nil {
			sessErr = vErr
			if errors.Is(vErr, security.ErrVerifyFailed) && strings.Contains(vErr.Error(), "timed out") {
				verifyFailureSummary = "verification timed out"
			} else {
				verifyFailureSummary = "verification failed"
			}
		}
		if vCode != 0 {
			exitCode = vCode
			if verifyFailureSummary == "" {
				verifyFailureSummary = "verification failed"
			}
		}
		postErr := sandbox.VerifyPostVerifyWorkspace(context.Background(), resolved.runner, inst, verifyState, sessErr == nil && exitCode == 0)
		if postErr != nil {
			if isSecurityFailure(postErr) || sessErr == nil {
				sessErr = postErr
			}
			exitCode = 1
			if !isSecurityFailure(postErr) {
				var be *security.BoundaryError
				if errors.As(postErr, &be) && be.Code() == "verify_mutated_tracked_files" {
					verifyFailureSummary = "verification modified tracked files"
				} else {
					verifyFailureSummary = "verification failed"
				}
			}
			recordEvent(domain.Event{Type: "verify.failed", Summary: postErr.Error()})
		}
	}
	closeProxy()
	var auditErr error
	if _, statErr := os.Stat(auditPath); statErr == nil {
		if auditLog, oerr := security.OpenAuditLog(auditPath, backstop); oerr != nil {
			auditErr = oerr
		} else if _, rerr := auditLog.ReadAll(); rerr != nil {
			auditErr = rerr
		}
	}
	diffBytes := 0
	var finalErr error

	seqMu.Lock()
	evBlocked := eventSecurityBlocked
	evAppendErr := appendErr
	seqMu.Unlock()

	var nextStatus domain.RunStatus
	switch {
	case evBlocked || isSecurityFailure(sessErr) || isSecurityFailure(diffErr) || isSecurityFailure(auditErr):
		nextStatus = domain.RunStatusBlocked
		exitCode = 1
		runRec.Summary = "run blocked by host security policy"
		switch {
		case diffErr != nil:
			finalErr = diffErr
		case sessErr != nil:
			finalErr = sessErr
		case auditErr != nil:
			finalErr = auditErr
		default:
			finalErr = evAppendErr
		}
		recordEvent(domain.Event{Type: "security.blocked", Summary: runRec.Summary})
	case diffErr != nil:
		nextStatus = domain.RunStatusFailed
		if exitCode == 0 {
			exitCode = 1
		}
		runRec.Summary = "diff extraction failed"
		finalErr = diffErr
		recordEvent(domain.Event{Type: "run.failed", Summary: runRec.Summary})
	case auditErr != nil:
		nextStatus = domain.RunStatusFailed
		if exitCode == 0 {
			exitCode = 1
		}
		runRec.Summary = "audit log integrity check failed"
		finalErr = auditErr
		recordEvent(domain.Event{Type: "run.failed", Summary: runRec.Summary})
	default:
		if len(patch) > 0 {
			if serr := st.SaveDiff(context.Background(), runID, patch); serr != nil {
				nextStatus = domain.RunStatusBlocked
				exitCode = 1
				runRec.Summary = "diff persistence blocked"
				finalErr = serr
				recordEvent(domain.Event{Type: "security.blocked", Summary: runRec.Summary})
				break
			}
			diffBytes = len(patch)
		}
		switch {
		case sigCtx.Err() != nil:
			nextStatus = domain.RunStatusCancelled
			if exitCode == 0 {
				exitCode = 130
			}
			runRec.Summary = "run cancelled"
		case errors.Is(runCtx.Err(), context.DeadlineExceeded):
			nextStatus = domain.RunStatusFailed
			exitCode = 124
			runRec.Summary = "chore-mode max_duration exceeded"
			finalErr = security.CircuitTrippedError("chore-mode max_duration exceeded")
			recordEvent(domain.Event{Type: "chore.timeout", Summary: runRec.Summary})
		case evAppendErr != nil:
			nextStatus = domain.RunStatusFailed
			if exitCode == 0 {
				exitCode = 1
			}
			runRec.Summary = "transcript persistence failed"
			finalErr = evAppendErr
		case exitCode == 0 && sessErr == nil:
			nextStatus = domain.RunStatusSucceeded
			runRec.Summary = "run succeeded"
		default:
			nextStatus = domain.RunStatusFailed
			if exitCode == 0 {
				exitCode = 1
			}
			if verifyFailureSummary != "" {
				runRec.Summary = verifyFailureSummary
			} else {
				runRec.Summary = fmt.Sprintf("run exited with code %d", exitCode)
			}
			finalErr = sessErr
		}
	}

	usage := closeProxy()
	if !usage.IsEmpty() {
		uCopy := usage
		runRec.Usage = &uCopy
	}
	if err := runRec.TransitionTo(nextStatus, time.Now().UTC()); err != nil {
		return err
	}
	runRec.ExitCode = exitCode
	if err := st.UpdateRun(context.Background(), runRec); err != nil {
		return err
	}
	if otlpExp != nil {
		verdict := domain.VerdictFail
		if runRec.Status == domain.RunStatusSucceeded {
			verdict = domain.VerdictPass
		}
		prov, model, inTok, outTok := usageTelemetryFields(runRec.Usage)
		otlpExp.RecordSpan(telemetry.GenAIRunSpan(runRec, telemetry.NewTraceID(), "", prov, model, inTok, outTok, "", "", verdict, nil))
		_ = otlpExp.Flush(context.Background())
	}

	return finishRunOutput(cmd, rootOpts, runRec, diffBytes, finalErr)
}

func usageTelemetryFields(u *domain.UsageSummary) (provider, model string, inTok, outTok int64) {
	if u == nil {
		return "", "", 0, 0
	}
	if len(u.Providers) > 0 {
		provider = u.Providers[0]
	}
	return provider, u.LastModel, u.InputTokens, u.OutputTokens
}

type resolvedRunSetup struct {
	absRepo       string
	stateDir      string
	mode          domain.RunMode
	breaker       *proxy.Breaker
	repoCfg       domain.RepoConfig
	hostCeilings  domain.SandboxResourceCaps
	effectiveCaps domain.SandboxResourceCaps
	verifyCmd     string
	runner        sandbox.Runner
	adapter       harness.Adapter
	shimBin       string
}

func resolveRunSetup(cmd *cobra.Command, opts runOptions, backstop *security.SecretBackstop) (resolvedRunSetup, error) {
	if strings.ContainsAny(opts.placeholderToken, "\r\n\x00") || strings.TrimSpace(opts.placeholderToken) == "" {
		return resolvedRunSetup{}, security.InvalidInputError("invalid placeholder token")
	}
	if opts.placeholderToken != proxy.DefaultPlaceholderToken {
		if err := backstop.Check([]byte(opts.placeholderToken)); err != nil {
			return resolvedRunSetup{}, err
		}
	}

	absRepo, err := filepath.Abs(opts.repoDir)
	if err != nil {
		return resolvedRunSetup{}, security.InvalidInputError("cannot resolve repo path")
	}
	info, err := os.Stat(absRepo)
	if err != nil || !info.IsDir() {
		return resolvedRunSetup{}, security.InvalidInputError("repo path must be an existing directory")
	}
	if err := proxy.CheckRepoMCPBlocked(absRepo); err != nil {
		return resolvedRunSetup{}, err
	}

	mode := domain.RunModeCraft
	if opts.choreMode {
		mode = domain.RunModeChore
	}
	breaker, err := proxy.NewBreaker(mode, proxy.BreakerConfig{
		MaxDuration: opts.maxDuration,
		MaxRequests: opts.maxRequests,
		MaxSpendUSD: opts.maxSpendUSD,
	})
	if err != nil {
		return resolvedRunSetup{}, err
	}

	repoCfg, _, err := sandbox.LoadRepoConfig(absRepo, backstop)
	if err != nil {
		return resolvedRunSetup{}, err
	}
	imageChanged := cmd.Flags().Changed("image")
	dfChanged := cmd.Flags().Changed("dockerfile")
	if imageChanged && dfChanged {
		return resolvedRunSetup{}, security.InvalidInputError("cannot pass both --image and --dockerfile")
	}
	if imageChanged {
		repoCfg.Image = opts.image
		repoCfg.Dockerfile = ""
	}
	if dfChanged {
		repoCfg.Dockerfile = opts.dockerfile
		repoCfg.Image = ""
	}

	verifyCmd := repoCfg.Verify
	if cmd.Flags().Changed("verify") {
		verifyCmd = opts.verifyCmd
	}
	if strings.ContainsAny(verifyCmd, "\r\n\x00") {
		return resolvedRunSetup{}, security.InvalidInputError("verify command contains invalid control characters")
	}

	harnessName := strings.TrimSpace(opts.harnessName)
	if harnessName == "" {
		harnessName = strings.TrimSpace(repoCfg.Harness)
	}
	if harnessName == "" {
		harnessName = "exec"
	}
	if err := repoCfg.Validate(); err != nil {
		return resolvedRunSetup{}, err
	}
	hostCeilings, err := resolveResourceCeilings(cmd, opts.resourceCeilings)
	if err != nil {
		return resolvedRunSetup{}, err
	}
	repoCaps, err := repoCfg.ResourceCaps()
	if err != nil {
		return resolvedRunSetup{}, security.InvalidInputError("invalid repo sandbox resource caps")
	}
	effectiveCaps, err := domain.TightenSandboxResourceCaps(hostCeilings, repoCaps)
	if err != nil {
		return resolvedRunSetup{}, security.InvalidInputError("invalid sandbox resource caps")
	}

	hReg := harness.DefaultRegistry()
	adapter, ok := hReg.Get(harnessName)
	if !ok {
		return resolvedRunSetup{}, security.InvalidInputError("unknown harness adapter")
	}
	runner, shimBin, err := resolveSandboxRunner(opts.runnerName, opts.runnerCmd, hostCeilings)
	if err != nil {
		return resolvedRunSetup{}, err
	}
	if runner.Name() == "command" && adapter.Name() == "acp" {
		return resolvedRunSetup{}, security.InvalidInputError("--runner command does not support interactive --harness acp")
	}

	stateDir := opts.stateDir
	if strings.TrimSpace(stateDir) == "" {
		stateDir = defaultStateDir()
	}
	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return resolvedRunSetup{}, security.InvalidInputError("cannot resolve state directory")
	}
	stateDir = absStateDir

	return resolvedRunSetup{
		absRepo:       absRepo,
		stateDir:      stateDir,
		mode:          mode,
		breaker:       breaker,
		repoCfg:       repoCfg,
		hostCeilings:  hostCeilings,
		effectiveCaps: effectiveCaps,
		verifyCmd:     verifyCmd,
		runner:        runner,
		adapter:       adapter,
		shimBin:       shimBin,
	}, nil
}

func startRunProxy(ctx context.Context, opts runOptions, setup resolvedRunSetup, auditPath string, backstop *security.SecretBackstop, canary *security.Canary, promptBroker proxy.MCPHumanPromptBroker, stateDir, sessionID string) (string, *proxy.MCPProxy, []string, bool, func() domain.UsageSummary, error) {
	sockDir, err := os.MkdirTemp("/tmp", "oap-run-*")
	if err != nil {
		return "", nil, nil, false, nil, security.InvalidInputError("cannot create proxy socket directory")
	}
	sockPath := filepath.Join(sockDir, "proxy.sock")

	if setup.runner.Name() == "docker" && needsSELinuxSPCProxy() {
		var (
			mcpNames         []string
			mcpUnenforceable bool
		)
		if strings.TrimSpace(opts.configPath) != "" {
			cfg, cerr := proxy.LoadConfig(opts.configPath)
			if cerr != nil {
				_ = os.RemoveAll(sockDir)
				return "", nil, nil, false, nil, cerr
			}
			if len(cfg.MCPServers) > 0 {
				mcpSpecs, serr := proxy.BuildMCPSpecs(cfg)
				if serr != nil {
					_ = os.RemoveAll(sockDir)
					return "", nil, nil, false, nil, serr
				}
				mcpUnenforceable = true
				mcpNames = make([]string, 0, len(mcpSpecs))
				for _, sp := range mcpSpecs {
					if backstop != nil && backstop.HasSecret([]byte(sp.Name)) {
						continue
					}
					mcpNames = append(mcpNames, sp.Name)
				}
			}
		}
		usageDir, uerr := os.MkdirTemp("", "oap-run-usage-")
		if uerr != nil {
			_ = os.RemoveAll(sockDir)
			return "", nil, nil, false, nil, security.InvalidInputError("cannot create proxy usage directory")
		}
		usagePath := filepath.Join(usageDir, "usage.json")
		sp, stopChild, serr := startSELinuxProxySubprocess(ctx, selinuxProxySpec{
			configPath:       opts.configPath,
			placeholderToken: opts.placeholderToken,
			auditLogPath:     auditPath,
			stateDir:         stateDir,
			sessionID:        sessionID,
			usageOutPath:     usagePath,
			choreMode:        opts.choreMode,
			maxDuration:      opts.maxDuration,
			maxRequests:      opts.maxRequests,
			maxSpendUSD:      opts.maxSpendUSD,
			canary:           canary,
		}, sockDir, sockPath)
		if serr != nil {
			_ = os.RemoveAll(usageDir)
			return "", nil, nil, false, nil, serr
		}
		return sp, nil, mcpNames, mcpUnenforceable, func() domain.UsageSummary {
			stopChild()
			u, _ := proxy.ReadUsageSummaryFile(usagePath, backstop)
			_ = os.RemoveAll(usageDir)
			return u
		}, nil
	}

	auditLog, err := security.OpenAuditLog(auditPath, backstop)
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, nil, false, nil, err
	}

	reg, mcpProxy, mcpNames, pricingEstimator, err := buildProxyComponents(opts.configPath, opts.placeholderToken, auditLog, backstop, canary, promptBroker, sessionID)
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, nil, false, nil, err
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       sockPath,
		Registry:         reg,
		PlaceholderToken: opts.placeholderToken,
		Breaker:          setup.breaker,
		PricingEstimator: pricingEstimator,
		AuditLog:         auditLog,
		Backstop:         backstop,
		MCP:              mcpProxy,
	})
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, nil, false, nil, err
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, nil, false, nil, err
	}

	cleanup := func() domain.UsageSummary {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = wait()
		u := srv.Usage()
		_ = os.RemoveAll(sockDir)
		return u
	}
	return sockPath, mcpProxy, mcpNames, false, cleanup, nil
}

type selinuxProxySpec struct {
	configPath          string
	upstreamSock        string
	providerKinds       map[string]string
	placeholderToken    string
	auditLogPath        string
	stateDir            string
	sessionID           string
	usageOutPath        string
	choreMode           bool
	maxDuration         time.Duration
	maxRequests         int
	maxSpendUSD         float64
	canary              *security.Canary
	isolateProcessGroup bool
}

func startSELinuxProxySubprocess(ctx context.Context, spec selinuxProxySpec, sockDir, sockPath string) (string, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(sockPath) > proxy.MaxUnixSocketPathLen {
		_ = os.RemoveAll(sockDir)
		return "", nil, security.InvalidInputError("proxy socket path exceeds unix socket limit")
	}
	selfExe, err := os.Executable()
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, security.InvalidInputError("cannot locate oap executable for SELinux proxy")
	}
	if _, err := exec.LookPath("runcon"); err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, security.InvalidInputError("runcon not available on SELinux-enforcing host")
	}

	proxyArgs := []string{
		"-t", "spc_t",
		"/bin/sh", "-c", `exec "$@"`, "_",
		selfExe, "proxy",
		"--sock", sockPath,
		"--placeholder-token", spec.placeholderToken,
	}
	if strings.TrimSpace(spec.upstreamSock) != "" {
		proxyArgs = append(proxyArgs, "--upstream-sock", spec.upstreamSock)
	}
	if len(spec.providerKinds) > 0 {
		pairs := make([]string, 0, len(spec.providerKinds))
		for k, v := range spec.providerKinds {
			pairs = append(pairs, strings.TrimSpace(k)+"="+strings.TrimSpace(v))
		}
		sort.Strings(pairs)
		proxyArgs = append(proxyArgs, "--provider-kinds", strings.Join(pairs, ","))
	}
	if strings.TrimSpace(spec.auditLogPath) != "" {
		proxyArgs = append(proxyArgs, "--audit-log", spec.auditLogPath)
	}
	if strings.TrimSpace(spec.stateDir) != "" {
		proxyArgs = append(proxyArgs, "--state-dir", spec.stateDir)
	}
	if strings.TrimSpace(spec.sessionID) != "" {
		proxyArgs = append(proxyArgs, "--session-id", spec.sessionID)
	}
	if strings.TrimSpace(spec.usageOutPath) != "" {
		proxyArgs = append(proxyArgs, "--usage-out", spec.usageOutPath)
	}
	if spec.canary != nil {
		proxyArgs = append(proxyArgs, "--canary-env", "OAP_INTERNAL_CANARY")
	}
	if strings.TrimSpace(spec.configPath) != "" {
		proxyArgs = append(proxyArgs, "--config", spec.configPath)
	}
	if spec.choreMode {
		proxyArgs = append(proxyArgs, "--chore-mode")
		if spec.maxDuration > 0 {
			proxyArgs = append(proxyArgs, "--max-duration", spec.maxDuration.String())
		}
		if spec.maxRequests > 0 {
			proxyArgs = append(proxyArgs, "--max-requests", strconv.Itoa(spec.maxRequests))
		}
		if spec.maxSpendUSD > 0 {
			proxyArgs = append(proxyArgs, "--max-spend-usd", strconv.FormatFloat(spec.maxSpendUSD, 'f', -1, 64))
		}
	}

	proxyCtx, cancelProxy := context.WithCancel(context.Background())
	cmd := exec.CommandContext(proxyCtx, "runcon", proxyArgs...) //nolint:gosec // transitions host proxy process into spc_t on SELinux-enforcing Fedora hosts (2026-12-09)
	if spec.isolateProcessGroup {
		setIsolatedProcessGroup(cmd)
	}
	if entry := spec.canary.EnvEntry("OAP_INTERNAL_CANARY"); entry != "" {
		cmd.Env = append(os.Environ(), entry)
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		cancelProxy()
		_ = os.RemoveAll(sockDir)
		return "", nil, security.PluginFailedError("cannot start SELinux spc_t proxy process")
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var stopOnce sync.Once
	stopChild := func() {
		stopOnce.Do(func() {
			select {
			case waitErr := <-waitCh:
				_ = waitErr
			default:
				if spec.isolateProcessGroup {
					_ = signalIsolatedProcessGroup(cmd, syscall.SIGTERM)
				} else if cmd.Process != nil {
					_ = cmd.Process.Signal(syscall.SIGTERM)
				}
				select {
				case waitErr := <-waitCh:
					_ = waitErr
				case <-time.After(6 * time.Second):
					cancelProxy()
					if spec.isolateProcessGroup {
						_ = killIsolatedProcessGroup(cmd)
					} else if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					waitErr := <-waitCh
					_ = waitErr
				}
			}
			cancelProxy()
			_ = os.RemoveAll(sockDir)
		})
	}

	dialer := &net.Dialer{Timeout: 100 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			stopChild()
			return "", nil, ctx.Err()
		}
		if conn, derr := dialer.DialContext(ctx, "unix", sockPath); derr == nil {
			_ = conn.Close()
			return sockPath, stopChild, nil
		}
		select {
		case <-ctx.Done():
			stopChild()
			return "", nil, ctx.Err()
		case waitErr := <-waitCh:
			_ = waitErr
			cancelProxy()
			_ = os.RemoveAll(sockDir)
			return "", nil, security.PluginFailedError("SELinux proxy process exited before socket became ready")
		case <-time.After(25 * time.Millisecond):
		}
	}

	stopChild()
	return "", nil, security.PluginFailedError("timed out waiting for SELinux proxy socket")
}

func drainHarnessSession(
	cmd *cobra.Command,
	rootOpts *rootOptions,
	adapter harness.Adapter,
	sess *harness.Session,
	recordEvent func(domain.Event),
) (int, error) {
	for ev := range adapter.Events(sess) {
		recordEvent(ev)
		if !rootOpts.jsonOutput {
			printHumanEvent(cmd, ev)
		}
	}
	return sess.Wait()
}

func runSandboxVerify(
	ctx context.Context,
	cmd *cobra.Command,
	rootOpts *rootOptions,
	runner sandbox.Runner,
	inst *sandbox.Instance,
	runID string,
	verifyCmd string,
	verifyTimeout time.Duration,
	backstop *security.SecretBackstop,
	canary *security.Canary,
	recordEvent func(domain.Event),
) (int, error) {
	if err := backstop.Check([]byte(verifyCmd)); err != nil {
		return 1, err
	}
	verifyCtx := ctx
	if verifyTimeout > 0 {
		var cancel context.CancelFunc
		verifyCtx, cancel = context.WithTimeout(ctx, verifyTimeout)
		defer cancel()
	}
	execAdapter := &harness.ExecAdapter{}
	recordEvent(domain.Event{Type: "verify.started", Summary: "running post-execution verification"})
	sess, err := execAdapter.Start(verifyCtx, harness.StartConfig{
		RunID:    runID,
		Runner:   runner,
		Instance: inst,
		Command:  []string{"sh", "-c", verifyCmd},
		Backstop: backstop,
		Canary:   canary,
	})
	if err != nil {
		return 1, err
	}
	code, werr := drainHarnessSession(cmd, rootOpts, execAdapter, sess, recordEvent)
	if verifyTimeout > 0 && errors.Is(verifyCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		recordEvent(domain.Event{
			Type:     "verify.finished",
			Summary:  "verification timed out",
			Metadata: map[string]string{"exit_code": "124"},
		})
		return 124, security.VerifyFailedError("verification command timed out")
	}
	recordEvent(domain.Event{
		Type:     "verify.finished",
		Summary:  fmt.Sprintf("verification exited with code %d", code),
		Metadata: map[string]string{"exit_code": strconv.Itoa(code)},
	})
	return code, werr
}

func printHumanEvent(cmd *cobra.Command, ev domain.Event) {
	switch ev.Type {
	case "output.stdout":
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), ev.Summary)
	case "output.stderr":
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), ev.Summary)
	case "acp.update":
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[acp] %s\n", ev.Summary)
	case "security.redacted", "security.blocked":
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[security] %s\n", ev.Summary)
	}
}

func finishRunOutput(cmd *cobra.Command, rootOpts *rootOptions, run domain.Run, diffBytes int, runErr error) error {
	res := runResultInfo{
		RunID:           run.ID,
		Mode:            run.Mode,
		Status:          run.Status,
		Runner:          run.Runner,
		Harness:         run.Harness,
		ExitCode:        run.ExitCode,
		DiffBytes:       diffBytes,
		Summary:         run.Summary,
		Usage:           run.Usage,
		RoutingDecision: run.RoutingDecision,
	}
	if rootOpts.jsonOutput {
		if err := writeJSON(cmd.OutOrStdout(), res); err != nil {
			return err
		}
		if run.ExitCode != 0 {
			return exitError{code: run.ExitCode}
		}
		return nil
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap run %s: status=%s exit=%d diff=%dB\n",
		run.ID, run.Status, run.ExitCode, diffBytes)
	if run.ExitCode != 0 {
		return exitError{code: run.ExitCode, err: runErr}
	}
	return nil
}

func generateRunID() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", security.InvalidInputError("cannot generate run identifier")
	}
	return "run-" + hex.EncodeToString(buf), nil
}

func resolveSandboxRunner(runnerName string, runnerCmd []string, hostCeilings domain.SandboxResourceCaps) (sandbox.Runner, string, error) {
	sReg := sandbox.NewRegistry()
	if err := sReg.Register(&sandbox.DockerRunner{DefaultImage: "alpine:latest", ResourceCeilings: hostCeilings}); err != nil {
		return nil, "", err
	}
	if err := sReg.Register(&sandbox.DirectRunner{}); err != nil {
		return nil, "", err
	}
	if len(runnerCmd) > 0 && strings.TrimSpace(runnerCmd[0]) != "" {
		if err := sReg.Register(&sandbox.CommandRunner{RunnerName: "command", Command: runnerCmd}); err != nil {
			return nil, "", err
		}
	}

	name := strings.TrimSpace(runnerName)
	var shimBin string
	var err error
	switch name {
	case "docker":
		shimBin, err = proxy.ResolveCurrentContainerShimPath()
		if err != nil {
			return nil, "", err
		}
		if _, serr := os.Stat(shimBin); serr != nil {
			return nil, "", security.InvalidInputError("container shim binary not found on host")
		}
	case "direct":
	case "command":
		if len(runnerCmd) == 0 || strings.TrimSpace(runnerCmd[0]) == "" {
			return nil, "", security.InvalidInputError("--runner command requires --runner-cmd")
		}
	default:
		return nil, "", security.InvalidInputError("unsupported runner; expected docker, direct, or command")
	}
	runner, ok := sReg.Get(name)
	if !ok {
		return nil, "", security.InvalidInputError("unsupported runner; expected docker, direct, or command")
	}
	return runner, shimBin, nil
}

func detectHeadCommit(ctx context.Context, repoDir string) (string, bool) {
	if strings.TrimSpace(repoDir) == "" {
		return "", false
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", repoDir, "rev-parse", "--verify", "HEAD") //nolint:gosec // read-only git HEAD SHA capture for snapshot persistence (2026-12-15)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	sha := strings.TrimSpace(string(out))
	if sha == "" {
		return "", false
	}
	return sha, true
}

func isSecurityFailure(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, security.ErrSecretDetected) ||
		errors.Is(err, security.ErrSymlinkEscape) ||
		errors.Is(err, security.ErrCanaryLeak) ||
		errors.Is(err, security.ErrPathDenied)
}
