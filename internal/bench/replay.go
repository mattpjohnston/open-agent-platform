package bench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

var validGitSHA = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

// VariantProxySpec configures a per-variant host UDS proxy started during replay.
type VariantProxySpec struct {
	ConfigPath       string
	PlaceholderToken string
	Mode             domain.RunMode
	Backstop         *security.SecretBackstop
	Canary           *security.Canary
	UsageOutPath     string
}

// ReplayerConfig configures clean-room A/B snapshot replay, three-way scoring, and gate escalation.
type ReplayerConfig struct {
	Store            store.Store
	Runner           sandbox.Runner
	Harnesses        *harness.Registry
	Gates            *gate.Queue
	SkipGateEnqueue  bool
	Telemetry        *telemetry.OTLPExporter
	Backstop         *security.SecretBackstop
	Canary           *security.Canary
	WorkRoot         string
	ShimBinaryPath   string
	ResourceCeilings domain.SandboxResourceCaps
	ProxyLauncher    func(VariantProxySpec) (string, func(), error)
	DefaultScorers   []Scorer
	Now              func() time.Time
}

// ReplayRequest specifies a historical run snapshot and variant arms to compare in clean isolation.
type ReplayRequest struct {
	BenchID        string
	SourceRunID    string
	Snapshot       *domain.RunSnapshot
	Variants       []domain.BenchVariant
	Scorers        []Scorer
	VariantTimeout time.Duration
}

// Replayer reconstructs pinned clean-room workspaces from historical snapshots and compares A/B variants.
type Replayer struct {
	store            store.Store
	runner           sandbox.Runner
	harnesses        *harness.Registry
	gates            *gate.Queue
	telemetry        *telemetry.OTLPExporter
	backstop         *security.SecretBackstop
	canary           *security.Canary
	workRoot         string
	shimBinaryPath   string
	resourceCeilings domain.SandboxResourceCaps
	proxyLauncher    func(VariantProxySpec) (string, func(), error)
	defaultScorers   []Scorer
	now              func() time.Time
}

// NewReplayer validates cfg and returns a Replayer.
func NewReplayer(cfg ReplayerConfig) (*Replayer, error) {
	if cfg.Store == nil {
		return nil, security.InvalidInputError("bench replayer requires non-nil store")
	}
	if err := cfg.ResourceCeilings.Validate(); err != nil {
		return nil, security.InvalidInputError("invalid bench resource ceilings")
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	runner := cfg.Runner
	if runner == nil {
		runner = &sandbox.DirectRunner{}
	}
	harnesses := cfg.Harnesses
	if harnesses == nil {
		harnesses = harness.DefaultRegistry()
		_ = harnesses.Register(nativeagent.NewAdapter(nativeagent.Config{}))
	}
	var gates *gate.Queue
	if !cfg.SkipGateEnqueue {
		gates = cfg.Gates
		if gates == nil {
			gates = gate.NewQueue(cfg.Store, backstop, nowFn)
		}
	}
	return &Replayer{
		store:            cfg.Store,
		runner:           runner,
		harnesses:        harnesses,
		gates:            gates,
		telemetry:        cfg.Telemetry,
		backstop:         backstop,
		canary:           cfg.Canary,
		workRoot:         strings.TrimSpace(cfg.WorkRoot),
		shimBinaryPath:   strings.TrimSpace(cfg.ShimBinaryPath),
		resourceCeilings: cfg.ResourceCeilings,
		proxyLauncher:    cfg.ProxyLauncher,
		defaultScorers:   append([]Scorer(nil), cfg.DefaultScorers...),
		now:              nowFn,
	}, nil
}

// Replay runs each variant in an isolated detached checkout pinned to Snapshot.BaseCommit,
// scores outputs through three-way PASS/AMBIGUOUS/FAIL scorers, raises an accountability gate
// for AMBIGUOUS outcomes, emits optional OTLP GenAI spans, and persists the BenchReport.
func (r *Replayer) Replay(ctx context.Context, req ReplayRequest) (domain.BenchReport, error) {
	if r == nil || r.store == nil {
		return domain.BenchReport{}, security.InvalidInputError("replayer is not initialized")
	}
	if _, err := domain.NewRunID(req.SourceRunID); err != nil {
		return domain.BenchReport{}, security.InvalidInputError("invalid source run_id for bench replay")
	}
	if err := validateVariants(req.Variants, r.backstop); err != nil {
		return domain.BenchReport{}, err
	}
	if req.VariantTimeout < 0 {
		return domain.BenchReport{}, security.InvalidInputError("variant timeout must be non-negative")
	}

	benchID := strings.TrimSpace(req.BenchID)
	if benchID == "" {
		generated, err := generateBenchID()
		if err != nil {
			return domain.BenchReport{}, err
		}
		benchID = generated
	}
	if _, err := domain.NewBenchID(benchID); err != nil {
		return domain.BenchReport{}, security.InvalidInputError("invalid bench_id")
	}

	snap, err := r.resolveSnapshot(ctx, req)
	if err != nil {
		return domain.BenchReport{}, err
	}

	var workRootCleanup func()
	workRoot := r.workRoot
	if workRoot == "" {
		tmpRoot, mkErr := os.MkdirTemp("", "oap-bench-root-")
		if mkErr != nil {
			return domain.BenchReport{}, security.InvalidInputError("cannot create bench work root")
		}
		workRoot = tmpRoot
		workRootCleanup = func() { _ = os.RemoveAll(tmpRoot) }
	}
	if workRootCleanup != nil {
		defer workRootCleanup()
	}

	extraScorers := make([]Scorer, 0, len(r.defaultScorers)+len(req.Scorers))
	for _, sc := range r.defaultScorers {
		if sc != nil {
			extraScorers = append(extraScorers, sc)
		}
	}
	for _, sc := range req.Scorers {
		if sc != nil {
			extraScorers = append(extraScorers, sc)
		}
	}

	traceID := telemetry.NewTraceID()
	results := make([]domain.BenchVariantResult, 0, len(req.Variants))
	needsGateFlags := make([]bool, len(req.Variants))
	overallInputs := make([]domain.ScorerResult, 0, len(req.Variants))

	variantDiffs := make([][]byte, len(req.Variants))
	for idx, variant := range req.Variants {
		res, diffPatch, needsGate, err := r.replayVariant(ctx, benchID, idx, snap, variant, extraScorers, workRoot, req.VariantTimeout, traceID)
		if err != nil {
			return domain.BenchReport{}, err
		}
		results = append(results, res)
		variantDiffs[idx] = diffPatch
		needsGateFlags[idx] = needsGate
		overallInputs = append(overallInputs, domain.ScorerResult{
			Scorer:         variant.Name,
			Verdict:        res.Verdict,
			Score:          verdictScore(res.Verdict),
			NeedsHumanGate: res.Verdict == domain.VerdictAmbiguous,
		})
	}

	// Enqueue accountability gates only after all variants finish without fatal error
	// so failed multi-variant replays do not leave orphaned gates in SQLite.
	if r.gates != nil {
		for i := range results {
			if !needsGateFlags[i] {
				continue
			}
			vName := req.Variants[i].Name
			g, gErr := r.gates.Enqueue(ctx, gate.EnqueueRequest{
				RunID:  snap.RunID,
				Kind:   domain.GateKindAccountability,
				Reason: fmt.Sprintf("bench %s variant %s returned AMBIGUOUS verdict requiring human adjudication", benchID, vName),
				Metadata: map[string]string{
					"action":   string(domain.GateActionBench),
					"bench_id": benchID,
					"variant":  vName,
				},
				Mode: snap.Mode,
			})
			if gErr != nil {
				return domain.BenchReport{}, gErr
			}
			results[i].GateID = g.ID
		}
	}

	overallVerdict, _ := domain.AggregateVerdicts(overallInputs)
	report := domain.BenchReport{
		ID:             benchID,
		SourceRunID:    snap.RunID,
		Repo:           snap.Repo,
		BaseCommit:     snap.BaseCommit,
		CreatedAt:      r.now().UTC(),
		Variants:       results,
		OverallVerdict: overallVerdict,
		Summary:        fmt.Sprintf("replayed %d variants (%s)", len(results), overallVerdict),
	}
	if err := report.Validate(); err != nil {
		return domain.BenchReport{}, security.InvalidInputError("invalid bench report generated")
	}
	diffMap := make(map[string][]byte, len(results))
	for i := range results {
		if results[i].Status != domain.RunStatusBlocked && len(variantDiffs[i]) > 0 {
			diffMap[results[i].Variant] = variantDiffs[i]
		}
	}
	if err := r.store.SaveBenchReportWithDiffs(ctx, report, diffMap); err != nil {
		return domain.BenchReport{}, err
	}
	return report, nil
}

func (r *Replayer) resolveSnapshot(ctx context.Context, req ReplayRequest) (domain.RunSnapshot, error) {
	var snap domain.RunSnapshot
	if req.Snapshot != nil {
		snap = *req.Snapshot
	} else {
		loaded, found, err := r.store.GetSnapshot(ctx, req.SourceRunID)
		if err != nil {
			return domain.RunSnapshot{}, err
		}
		if !found {
			return domain.RunSnapshot{}, security.InvalidInputError("no snapshot recorded for source run")
		}
		snap = loaded
	}
	if snap.RunID != req.SourceRunID {
		return domain.RunSnapshot{}, security.InvalidInputError("snapshot run_id does not match source run_id")
	}
	if err := snap.Validate(); err != nil {
		return domain.RunSnapshot{}, security.InvalidInputError("invalid snapshot configuration")
	}
	if err := r.backstop.Check([]byte(snap.Repo + "\n" + snap.Prompt + "\n" + snap.VerifyCmd)); err != nil {
		return domain.RunSnapshot{}, err
	}
	for _, arg := range snap.Command {
		if err := r.backstop.Check([]byte(arg)); err != nil {
			return domain.RunSnapshot{}, err
		}
	}
	if err := security.VerifyPathWithinRoot(filepath.Dir(snap.Repo), filepath.Base(snap.Repo)); err != nil {
		return domain.RunSnapshot{}, err
	}
	if !validGitSHA.MatchString(snap.BaseCommit) {
		return domain.RunSnapshot{}, security.InvalidInputError("snapshot base_commit must be a hex git commit sha")
	}
	if _, err := runBenchGit(ctx, "", "-C", snap.Repo, "cat-file", "-e", snap.BaseCommit+"^{commit}"); err != nil {
		return domain.RunSnapshot{}, security.InvalidInputError("snapshot base_commit not found in source repository")
	}
	return snap, nil
}

func (r *Replayer) replayVariant(
	ctx context.Context,
	benchID string,
	idx int,
	snap domain.RunSnapshot,
	variant domain.BenchVariant,
	scorers []Scorer,
	workRoot string,
	timeout time.Duration,
	traceID string,
) (domain.BenchVariantResult, []byte, bool, error) {
	variantRunID := fmt.Sprintf("%s-v%d", benchID, idx)
	harnessName := strings.TrimSpace(variant.Harness)
	if harnessName == "" {
		harnessName = snap.Harness
	}
	adapter, ok := r.harnesses.Get(harnessName)
	if !ok {
		return domain.BenchVariantResult{}, nil, false, security.InvalidInputError("unknown harness adapter for bench variant")
	}

	cmdArgv := append([]string(nil), variant.Command...)
	if len(cmdArgv) == 0 {
		cmdArgv = append([]string(nil), snap.Command...)
	}
	if harnessName != "native" && (len(cmdArgv) == 0 || strings.TrimSpace(cmdArgv[0]) == "") {
		return domain.BenchVariantResult{}, nil, false, security.InvalidInputError("variant command must not be empty")
	}

	cleanRepoDir, cleanCheckout, err := materializePinnedCheckout(ctx, snap, variant.RepoPatch, workRoot, variantRunID)
	if err != nil {
		return domain.BenchVariantResult{}, nil, false, err
	}
	defer cleanCheckout()

	usageOutPath := filepath.Join(workRoot, variantRunID+"-usage.json")
	defer func() { _ = os.Remove(usageOutPath) }()

	placeholderTok := "oap-bench-placeholder-" + variantRunID
	proxySpec := VariantProxySpec{
		ConfigPath:       variant.ConfigPath,
		PlaceholderToken: placeholderTok,
		Mode:             snap.Mode,
		Backstop:         r.backstop,
		Canary:           r.canary,
		UsageOutPath:     usageOutPath,
	}
	var (
		proxySock string
		stopProxy func()
	)
	if r.proxyLauncher != nil {
		proxySock, stopProxy, err = r.proxyLauncher(proxySpec)
	} else {
		proxySock, stopProxy, err = startVariantProxy(proxySpec)
	}
	if err != nil {
		return domain.BenchVariantResult{}, nil, false, err
	}
	var stopProxyOnce sync.Once
	finishProxy := func() *domain.UsageSummary {
		stopProxyOnce.Do(func() {
			if stopProxy != nil {
				stopProxy()
			}
		})
		u, uerr := proxy.ReadUsageSummaryFile(usageOutPath, r.backstop)
		if uerr != nil || u.IsEmpty() {
			return nil
		}
		return &u
	}
	defer func() { _ = finishProxy() }()

	spec := sandbox.SandboxSpec{
		RunID:            variantRunID,
		RepoDir:          cleanRepoDir,
		RepoConfig:       snap.RepoConfig,
		ResourceCeilings: r.resourceCeilings,
		ProxySocketPath:  proxySock,
		ShimBinaryPath:   r.shimBinaryPath,
		PlaceholderToken: placeholderTok,
		WorkRoot:         workRoot,
		Backstop:         r.backstop,
		Canary:           r.canary,
	}
	prepared, err := r.runner.Prepare(ctx, spec)
	if err != nil {
		return domain.BenchVariantResult{}, nil, false, err
	}
	inst, err := r.runner.Start(ctx, prepared)
	if err != nil {
		return domain.BenchVariantResult{}, nil, false, err
	}
	defer func() {
		destroyCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = r.runner.Destroy(destroyCtx, inst)
	}()

	variantScorers := make([]Scorer, 0, 1+len(scorers))
	if strings.TrimSpace(snap.VerifyCmd) != "" {
		repoCaps, rerr := snap.RepoConfig.ResourceCaps()
		if rerr != nil {
			return domain.BenchVariantResult{}, nil, false, security.InvalidInputError("invalid bench repo resource caps")
		}
		verifyCaps, verr := domain.TightenSandboxResourceCaps(r.resourceCeilings, prepared.ResourceCaps)
		if verr != nil {
			return domain.BenchVariantResult{}, nil, false, security.InvalidInputError("invalid bench verify resource caps")
		}
		// Explicit verify timeout comes from the stricter of repo verify_timeout and caller
		// VariantTimeout; fall back to defaultScorerTimeout (2m) only when neither is set.
		// Host/runner ceilings then monotonically tighten (never extend) that timeout.
		verifyTimeout := repoCaps.VerifyTimeout
		if timeout > 0 && (verifyTimeout <= 0 || timeout < verifyTimeout) {
			verifyTimeout = timeout
		}
		if verifyTimeout <= 0 {
			verifyTimeout = defaultScorerTimeout
		}
		if verifyCaps.VerifyTimeout > 0 && verifyCaps.VerifyTimeout < verifyTimeout {
			verifyTimeout = verifyCaps.VerifyTimeout
		}
		variantScorers = append(variantScorers, VerifyScorer{
			Timeout:  verifyTimeout,
			Backstop: r.backstop,
			Canary:   r.canary,
		})
	}
	variantScorers = append(variantScorers, scorers...)

	var env []string
	if variant.Provider != "" {
		env = append(env, "OAP_BENCH_PROVIDER="+variant.Provider)
	}
	if variant.Model != "" {
		env = append(env, "OAP_BENCH_MODEL="+variant.Model)
	}
	if variant.Profile != "" {
		env = append(env, "OAP_NATIVE_PROFILE="+variant.Profile)
	}
	if harnessName == "native" && strings.TrimSpace(variant.ConfigPath) != "" {
		env = append(env, "OAP_NATIVE_CONFIG_PATH="+strings.TrimSpace(variant.ConfigPath))
	}
	for k, v := range variant.Env {
		env = append(env, k+"="+v)
	}

	runCtx := ctx
	var runCancel context.CancelFunc
	if timeout > 0 {
		runCtx, runCancel = context.WithTimeout(ctx, timeout)
		defer runCancel()
	}

	startedAt := r.now().UTC()
	wallStart := time.Now()
	sess, err := adapter.Start(runCtx, harness.StartConfig{
		RunID:    variantRunID,
		Runner:   r.runner,
		Instance: inst,
		Command:  cmdArgv,
		Prompt:   snap.Prompt,
		Env:      env,
		Backstop: r.backstop,
		Canary:   r.canary,
	})
	if err != nil {
		if ctx.Err() != nil {
			return domain.BenchVariantResult{}, nil, false, ctx.Err()
		}
		startStatus := domain.RunStatusFailed
		startSummary := "variant harness startup failed"
		if isSecurityBlockErr(err) {
			startStatus = domain.RunStatusBlocked
			startSummary = "variant blocked by host security guard"
		}
		return r.buildFailedVariantResult(
			benchID, variantRunID, snap, variant, harnessName, r.runner.Name(),
			traceID, startedAt, max(time.Since(wallStart), 0), startStatus, 1, startSummary, "execution", finishProxy(),
		), nil, false, nil
	}

	var events []domain.Event
	var securityBlocked bool
	for ev := range adapter.Events(sess) {
		if err := r.backstop.Check([]byte(ev.Summary)); err != nil {
			securityBlocked = true
			continue
		}
		if r.canary != nil {
			if err := r.canary.Scan([]byte(ev.Summary)); err != nil {
				securityBlocked = true
				continue
			}
		}
		events = append(events, ev)
	}
	exitCode, sessErr := sess.Wait()
	duration := max(time.Since(wallStart), 0)

	diffPatch, verifyState, diffErr := sandbox.ExtractDiffAndCaptureVerifyIntegrity(ctx, r.runner, inst, true)
	if isSecurityBlockErr(sessErr) || isSecurityBlockErr(diffErr) {
		securityBlocked = true
	}

	var runStatus domain.RunStatus
	switch {
	case securityBlocked:
		runStatus = domain.RunStatusBlocked
		if exitCode == 0 {
			exitCode = 1
		}
	case diffErr != nil || sessErr != nil || exitCode != 0:
		runStatus = domain.RunStatusFailed
		if exitCode == 0 {
			exitCode = 1
		}
	default:
		runStatus = domain.RunStatusSucceeded
	}

	var scorerResults []domain.ScorerResult
	var variantVerdict domain.Verdict
	var needsGate bool

	if securityBlocked || runStatus == domain.RunStatusFailed {
		reason := "variant execution failed"
		if securityBlocked {
			reason = "variant blocked by host security guard"
		} else if diffErr != nil {
			reason = "variant diff extraction failed"
		}
		return r.buildFailedVariantResult(
			benchID, variantRunID, snap, variant, harnessName, r.runner.Name(),
			traceID, startedAt, duration, runStatus, exitCode, reason, "execution", finishProxy(),
		), nil, false, nil
	}

	scoreInput := ScoreInput{
		BenchID:              benchID,
		Variant:              variant,
		Snapshot:             snap,
		Runner:               r.runner,
		Instance:             inst,
		VerifyIntegrityState: verifyState,
		WorkDir:              inst.WorkDir,
		DiffPatch:            diffPatch,
		ExitCode:             exitCode,
		Duration:             duration,
		Events:               events,
	}
	for _, sc := range variantScorers {
		res, scErr := sc.Score(ctx, scoreInput)
		if scErr != nil {
			if ctx.Err() != nil {
				return domain.BenchVariantResult{}, nil, false, ctx.Err()
			}
			if isSecurityBlockErr(scErr) {
				runStatus = domain.RunStatusBlocked
				scorerResults = append(scorerResults, domain.ScorerResult{
					Scorer:  sc.Name(),
					Verdict: domain.VerdictFail,
					Score:   0.0,
					Summary: "scorer blocked by host security guard",
				})
				continue
			}
			scorerResults = append(scorerResults, domain.ScorerResult{
				Scorer:         sc.Name(),
				Verdict:        domain.VerdictAmbiguous,
				Score:          0.0,
				Summary:        "scorer execution failed",
				NeedsHumanGate: true,
			})
			continue
		}
		scorerResults = append(scorerResults, res)
	}
	variantVerdict, needsGate = domain.AggregateVerdicts(scorerResults)
	usageSummary := finishProxy()
	if usageSummary == nil {
		usageSummary = extractUsageFromEvents(events)
	}

	// Validate non-empty diffs with SecretBackstop before returning; persistence happens
	// strictly after SaveBenchReport succeeds so failed replays never leave orphaned diffs.
	var verifiedDiff []byte
	if runStatus != domain.RunStatusBlocked && len(diffPatch) > 0 {
		if len(diffPatch) > store.MaxDiffBytes {
			return domain.BenchVariantResult{}, nil, false, security.InvalidInputError("bench variant diff exceeds size limit")
		}
		if err := r.backstop.Check(diffPatch); err != nil {
			runStatus = domain.RunStatusBlocked
			variantVerdict = domain.VerdictFail
			needsGate = false
		} else {
			verifiedDiff = append([]byte(nil), diffPatch...)
		}
	}

	if r.telemetry != nil {
		pseudoRun := domain.Run{
			ID:        variantRunID,
			Repo:      snap.Repo,
			Mode:      snap.Mode,
			Status:    runStatus,
			Harness:   harnessName,
			Runner:    r.runner.Name(),
			ExitCode:  exitCode,
			Usage:     usageSummary,
			CreatedAt: startedAt,
			UpdatedAt: r.now().UTC(),
		}
		prov, model, inTok, outTok := resolveTelemetryUsage(variant.Provider, variant.Model, usageSummary)
		r.telemetry.RecordSpan(telemetry.GenAIRunSpan(
			pseudoRun, traceID, "", prov, model, inTok, outTok, benchID, variant.Name, variantVerdict, nil,
		))
	}

	summary := fmt.Sprintf("variant %s: %s (exit=%d)", variant.Name, variantVerdict, exitCode)
	return domain.BenchVariantResult{
		Variant:    variant.Name,
		RunID:      variantRunID,
		Harness:    harnessName,
		Provider:   variant.Provider,
		Model:      variant.Model,
		Status:     runStatus,
		ExitCode:   exitCode,
		DurationMS: duration.Milliseconds(),
		DiffBytes:  len(verifiedDiff),
		Usage:      usageSummary,
		Verdict:    variantVerdict,
		Scorers:    scorerResults,
		Summary:    summary,
	}, verifiedDiff, needsGate, nil
}

func extractUsageFromEvents(events []domain.Event) *domain.UsageSummary {
	var total domain.UsageSummary
	for _, ev := range events {
		if ev.Type != "usage.summary" || len(ev.Metadata) == 0 {
			continue
		}
		var u domain.UsageSummary
		if v, err := strconv.Atoi(ev.Metadata["requests"]); err == nil && v > 0 {
			u.Requests = v
		}
		if v, err := strconv.ParseInt(ev.Metadata["input_tokens"], 10, 64); err == nil && v > 0 {
			u.InputTokens = v
		}
		if v, err := strconv.ParseInt(ev.Metadata["output_tokens"], 10, 64); err == nil && v > 0 {
			u.OutputTokens = v
		}
		if v, err := strconv.ParseFloat(ev.Metadata["estimated_usd"], 64); err == nil && v > 0 {
			u.EstimatedUSD = v
		}
		if p := strings.TrimSpace(ev.Metadata["provider"]); p != "" {
			u.Providers = []string{p}
		}
		u.LastModel = strings.TrimSpace(ev.Metadata["model"])
		total.Add(u)
	}
	if total.IsEmpty() {
		return nil
	}
	return &total
}

func resolveTelemetryUsage(defaultProvider, defaultModel string, u *domain.UsageSummary) (provider, model string, inTok, outTok int64) {
	provider = strings.TrimSpace(defaultProvider)
	model = strings.TrimSpace(defaultModel)
	if u == nil {
		return provider, model, 0, 0
	}
	if provider == "" && len(u.Providers) > 0 {
		provider = u.Providers[0]
	}
	if model == "" && strings.TrimSpace(u.LastModel) != "" {
		model = strings.TrimSpace(u.LastModel)
	}
	return provider, model, u.InputTokens, u.OutputTokens
}

func (r *Replayer) buildFailedVariantResult(
	benchID, variantRunID string,
	snap domain.RunSnapshot,
	variant domain.BenchVariant,
	harnessName, runnerName, traceID string,
	startedAt time.Time,
	duration time.Duration,
	runStatus domain.RunStatus,
	exitCode int,
	reason, scorerName string,
	usageSummary *domain.UsageSummary,
) domain.BenchVariantResult {
	scorerResults := []domain.ScorerResult{{
		Scorer:  scorerName,
		Verdict: domain.VerdictFail,
		Score:   0.0,
		Summary: reason,
	}}
	if r.telemetry != nil {
		pseudoRun := domain.Run{
			ID:        variantRunID,
			Repo:      snap.Repo,
			Mode:      snap.Mode,
			Status:    runStatus,
			Harness:   harnessName,
			Runner:    runnerName,
			ExitCode:  exitCode,
			Usage:     usageSummary,
			CreatedAt: startedAt,
			UpdatedAt: r.now().UTC(),
		}
		prov, model, inTok, outTok := resolveTelemetryUsage(variant.Provider, variant.Model, usageSummary)
		r.telemetry.RecordSpan(telemetry.GenAIRunSpan(
			pseudoRun, traceID, "", prov, model, inTok, outTok, benchID, variant.Name, domain.VerdictFail, nil,
		))
	}
	return domain.BenchVariantResult{
		Variant:    variant.Name,
		RunID:      variantRunID,
		Harness:    harnessName,
		Provider:   variant.Provider,
		Model:      variant.Model,
		Status:     runStatus,
		ExitCode:   exitCode,
		DurationMS: duration.Milliseconds(),
		Usage:      usageSummary,
		Verdict:    domain.VerdictFail,
		Scorers:    scorerResults,
		Summary:    fmt.Sprintf("variant %s: %s (exit=%d)", variant.Name, domain.VerdictFail, exitCode),
	}
}

func materializePinnedCheckout(ctx context.Context, snap domain.RunSnapshot, repoPatch, workRoot, variantRunID string) (string, func(), error) {
	parent := filepath.Join(workRoot, "checkouts")
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return "", nil, security.InvalidInputError("cannot create bench checkout root")
	}
	checkoutRoot, err := os.MkdirTemp(parent, "chk-"+variantRunID+"-")
	if err != nil {
		return "", nil, security.InvalidInputError("cannot allocate bench checkout directory")
	}
	cleanup := func() { _ = os.RemoveAll(checkoutRoot) }
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			cleanup()
		}
	}()

	topRaw, err := runBenchGit(ctx, "", "-C", snap.Repo, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", nil, security.UpstreamFailedError("failed resolving source git repository root")
	}
	cloneSrc := strings.TrimSpace(string(topRaw))
	if cloneSrc == "" {
		return "", nil, security.UpstreamFailedError("source git repository root is empty")
	}
	absTop, err := filepath.EvalSymlinks(cloneSrc)
	if err != nil {
		absTop = cloneSrc
	}
	absSnap, err := filepath.EvalSymlinks(snap.Repo)
	if err != nil {
		absSnap = snap.Repo
	}
	relSubdir, relErr := filepath.Rel(absTop, absSnap)
	if relErr != nil || relSubdir == ".." || strings.HasPrefix(relSubdir, "../") {
		return "", nil, security.InvalidInputError("snapshot repo escapes git repository root")
	}

	checkoutDir := filepath.Join(checkoutRoot, "repo")
	if _, err := runBenchGit(ctx, "", "clone", "--no-hardlinks", "--quiet", "--no-checkout", cloneSrc, checkoutDir); err != nil {
		return "", nil, security.UpstreamFailedError("failed cloning source repository for bench replay")
	}
	if _, err := runBenchGit(ctx, checkoutDir, "checkout", "--quiet", "--detach", snap.BaseCommit); err != nil {
		return "", nil, security.UpstreamFailedError("failed checking out snapshot base commit")
	}

	if strings.TrimSpace(repoPatch) != "" {
		if _, err := runBenchGitWithStdin(ctx, checkoutDir, []byte(repoPatch), "apply", "--index", "--check", "-"); err != nil {
			return "", nil, security.InvalidInputError("variant repo_patch failed git apply verification")
		}
		if _, err := runBenchGitWithStdin(ctx, checkoutDir, []byte(repoPatch), "apply", "--index", "-"); err != nil {
			return "", nil, security.InvalidInputError("variant repo_patch failed to apply")
		}
		if _, err := runBenchGit(ctx, checkoutDir,
			"-c", "user.name=oap-bench",
			"-c", "user.email=oap-bench@local",
			"commit", "--no-gpg-sign", "--quiet", "--allow-empty", "-m", "oap-bench-patch"); err != nil {
			return "", nil, security.InvalidInputError("failed committing variant repo_patch")
		}
	}

	if err := security.VerifyWorkspaceNoSymlinkEscape(checkoutDir); err != nil {
		return "", nil, err
	}
	workCheckout := checkoutDir
	if relSubdir != "" && relSubdir != "." {
		workCheckout = filepath.Join(checkoutDir, relSubdir)
		info, serr := os.Stat(workCheckout)
		if serr != nil || !info.IsDir() {
			return "", nil, security.InvalidInputError("snapshot repo subdirectory not found at base commit")
		}
	}
	cleanupOnErr = false
	return workCheckout, cleanup, nil
}

func startVariantProxy(spec VariantProxySpec) (string, func(), error) {
	var reg *proxy.Registry
	var mcpProxy *proxy.MCPProxy
	var pricingEstimator *proxy.PricingEstimator
	trimmedCfg := strings.TrimSpace(spec.ConfigPath)
	if trimmedCfg == "" {
		var err error
		reg, err = proxy.BuildDefaultRegistry(os.Getenv)
		if err != nil {
			return "", nil, err
		}
	} else {
		absCfg, err := filepath.Abs(trimmedCfg)
		if err != nil {
			return "", nil, security.InvalidInputError("cannot resolve variant proxy config path")
		}
		if err := security.VerifyPathWithinRoot(filepath.Dir(absCfg), filepath.Base(absCfg)); err != nil {
			return "", nil, err
		}
		cfg, err := proxy.LoadConfig(absCfg)
		if err != nil {
			return "", nil, err
		}
		pricingEstimator, err = proxy.BuildPricingEstimator(cfg)
		if err != nil {
			return "", nil, err
		}
		reg, err = proxy.BuildRegistryForConfig(cfg, os.Getenv)
		if err != nil {
			return "", nil, err
		}
		mcpSpecs, err := proxy.BuildMCPSpecs(cfg)
		if err != nil {
			return "", nil, err
		}
		if len(mcpSpecs) > 0 {
			mcpProxy, err = proxy.NewMCPProxy(proxy.MCPProxyConfig{
				Servers:          mcpSpecs,
				PlaceholderToken: spec.PlaceholderToken,
				Backstop:         spec.Backstop,
				Canary:           spec.Canary,
			})
			if err != nil {
				return "", nil, err
			}
		}
	}

	mode := spec.Mode
	if !mode.Valid() {
		mode = domain.RunModeCraft
	}
	breaker, err := proxy.NewBreaker(mode, proxy.BreakerConfig{})
	if err != nil {
		return "", nil, err
	}

	sockDir, err := os.MkdirTemp("", "oap-bench-proxy-")
	if err == nil && len(filepath.Join(sockDir, "proxy.sock")) > 96 {
		_ = os.RemoveAll(sockDir)
		sockDir, err = os.MkdirTemp("/tmp", "oap-bench-proxy-")
	}
	if err != nil {
		return "", nil, security.InvalidInputError("cannot create bench proxy socket dir")
	}
	sockPath := filepath.Join(sockDir, "proxy.sock")
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       sockPath,
		Registry:         reg,
		PlaceholderToken: spec.PlaceholderToken,
		Breaker:          breaker,
		PricingEstimator: pricingEstimator,
		Backstop:         spec.Backstop,
		MCP:              mcpProxy,
	})
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, err
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, err
	}
	cleanup := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = wait()
		if strings.TrimSpace(spec.UsageOutPath) != "" {
			_ = proxy.WriteUsageSummaryFile(spec.UsageOutPath, srv.Usage(), spec.Backstop)
		}
		_ = os.RemoveAll(sockDir)
	}
	return sockPath, cleanup, nil
}

func runBenchGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return runBenchGitWithStdin(ctx, dir, nil, args...)
}

func runBenchGitWithStdin(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...) //nolint:gosec // isolated host git invocation with explicit flags (2026-12-15)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

func isSecurityBlockErr(err error) bool {
	return errors.Is(err, security.ErrSecretDetected) ||
		errors.Is(err, security.ErrCanaryLeak) ||
		errors.Is(err, security.ErrMCPDenied) ||
		errors.Is(err, security.ErrSymlinkEscape) ||
		errors.Is(err, security.ErrPathDenied)
}

func verdictScore(v domain.Verdict) float64 {
	switch v {
	case domain.VerdictPass:
		return 1.0
	case domain.VerdictAmbiguous:
		return 0.5
	case domain.VerdictFail:
		return 0.0
	default:
		return 0.0
	}
}

func generateBenchID() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", security.InvalidInputError("cannot generate bench identifier")
	}
	return "bench-" + hex.EncodeToString(buf), nil
}
