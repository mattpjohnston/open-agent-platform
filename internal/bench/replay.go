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
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

var validGitSHA = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

// ReplayerConfig configures clean-room A/B snapshot replay, three-way scoring, and gate escalation.
type ReplayerConfig struct {
	Store          store.Store
	Runner         sandbox.Runner
	Harnesses      *harness.Registry
	Gates          *gate.Queue
	Telemetry      *telemetry.OTLPExporter
	Backstop       *security.SecretBackstop
	Canary         *security.Canary
	WorkRoot       string
	ShimBinaryPath string
	DefaultScorers []Scorer
	Now            func() time.Time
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
	store          store.Store
	runner         sandbox.Runner
	harnesses      *harness.Registry
	gates          *gate.Queue
	telemetry      *telemetry.OTLPExporter
	backstop       *security.SecretBackstop
	canary         *security.Canary
	workRoot       string
	shimBinaryPath string
	defaultScorers []Scorer
	now            func() time.Time
}

// NewReplayer validates cfg and returns a Replayer.
func NewReplayer(cfg ReplayerConfig) (*Replayer, error) {
	if cfg.Store == nil {
		return nil, security.InvalidInputError("bench replayer requires non-nil store")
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
	}
	gates := cfg.Gates
	if gates == nil {
		gates = gate.NewQueue(cfg.Store, backstop, nowFn)
	}
	return &Replayer{
		store:          cfg.Store,
		runner:         runner,
		harnesses:      harnesses,
		gates:          gates,
		telemetry:      cfg.Telemetry,
		backstop:       backstop,
		canary:         cfg.Canary,
		workRoot:       strings.TrimSpace(cfg.WorkRoot),
		shimBinaryPath: strings.TrimSpace(cfg.ShimBinaryPath),
		defaultScorers: append([]Scorer(nil), cfg.DefaultScorers...),
		now:            nowFn,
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

	scorers := make([]Scorer, 0, 1+len(r.defaultScorers)+len(req.Scorers))
	if strings.TrimSpace(snap.VerifyCmd) != "" {
		scorers = append(scorers, VerifyScorer{
			Timeout:  req.VariantTimeout,
			Backstop: r.backstop,
			Canary:   r.canary,
		})
	}
	for _, sc := range r.defaultScorers {
		if sc != nil {
			scorers = append(scorers, sc)
		}
	}
	for _, sc := range req.Scorers {
		if sc != nil {
			scorers = append(scorers, sc)
		}
	}

	traceID := telemetry.NewTraceID()
	results := make([]domain.BenchVariantResult, 0, len(req.Variants))
	overallInputs := make([]domain.ScorerResult, 0, len(req.Variants))

	for idx, variant := range req.Variants {
		res, err := r.replayVariant(ctx, benchID, idx, snap, variant, scorers, workRoot, req.VariantTimeout, traceID)
		if err != nil {
			return domain.BenchReport{}, err
		}
		results = append(results, res)
		overallInputs = append(overallInputs, domain.ScorerResult{
			Scorer:         variant.Name,
			Verdict:        res.Verdict,
			Score:          verdictScore(res.Verdict),
			NeedsHumanGate: res.Verdict == domain.VerdictAmbiguous,
		})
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
	if err := r.store.SaveBenchReport(ctx, report); err != nil {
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
	if err := security.VerifyWorkspaceNoSymlinkEscape(snap.Repo); err != nil {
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
) (domain.BenchVariantResult, error) {
	variantRunID := fmt.Sprintf("%s-v%d", benchID, idx)
	harnessName := strings.TrimSpace(variant.Harness)
	if harnessName == "" {
		harnessName = snap.Harness
	}
	adapter, ok := r.harnesses.Get(harnessName)
	if !ok {
		return domain.BenchVariantResult{}, security.InvalidInputError("unknown harness adapter for bench variant")
	}

	cmdArgv := append([]string(nil), variant.Command...)
	if len(cmdArgv) == 0 {
		cmdArgv = append([]string(nil), snap.Command...)
	}
	if len(cmdArgv) == 0 || strings.TrimSpace(cmdArgv[0]) == "" {
		return domain.BenchVariantResult{}, security.InvalidInputError("variant command must not be empty")
	}

	cleanRepoDir, cleanCheckout, err := materializePinnedCheckout(ctx, snap, variant.RepoPatch, workRoot, variantRunID)
	if err != nil {
		return domain.BenchVariantResult{}, err
	}
	defer cleanCheckout()

	placeholderTok := "oap-bench-placeholder-" + variantRunID
	proxySock, stopProxy, err := startVariantProxy(variant.ConfigPath, placeholderTok, r.backstop, r.canary)
	if err != nil {
		return domain.BenchVariantResult{}, err
	}
	defer stopProxy()

	spec := sandbox.SandboxSpec{
		RunID:            variantRunID,
		RepoDir:          cleanRepoDir,
		ProxySocketPath:  proxySock,
		ShimBinaryPath:   r.shimBinaryPath,
		PlaceholderToken: placeholderTok,
		WorkRoot:         workRoot,
		Backstop:         r.backstop,
		Canary:           r.canary,
	}
	prepared, err := r.runner.Prepare(ctx, spec)
	if err != nil {
		return domain.BenchVariantResult{}, err
	}
	inst, err := r.runner.Start(ctx, prepared)
	if err != nil {
		return domain.BenchVariantResult{}, err
	}
	defer func() {
		destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = r.runner.Destroy(destroyCtx, inst)
	}()

	var env []string
	if variant.Provider != "" {
		env = append(env, "OAP_BENCH_PROVIDER="+variant.Provider)
	}
	if variant.Model != "" {
		env = append(env, "OAP_BENCH_MODEL="+variant.Model)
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
		return domain.BenchVariantResult{}, err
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

	diffPatch, diffErr := r.runner.ExtractDiff(ctx, inst)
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
		scorerResults = []domain.ScorerResult{{
			Scorer:  "execution",
			Verdict: domain.VerdictFail,
			Score:   0.0,
			Summary: reason,
		}}
		variantVerdict = domain.VerdictFail
	} else {
		scoreInput := ScoreInput{
			BenchID:   benchID,
			Variant:   variant,
			Snapshot:  snap,
			Runner:    r.runner,
			Instance:  inst,
			WorkDir:   inst.WorkDir,
			DiffPatch: diffPatch,
			ExitCode:  exitCode,
			Duration:  duration,
			Events:    events,
		}
		for _, sc := range scorers {
			res, scErr := sc.Score(ctx, scoreInput)
			if scErr != nil {
				if isSecurityBlockErr(scErr) {
					return domain.BenchVariantResult{}, scErr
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
	}

	var gateID string
	if needsGate && r.gates != nil {
		g, gErr := r.gates.Enqueue(ctx, gate.EnqueueRequest{
			RunID:    snap.RunID,
			Kind:     domain.GateKindAccountability,
			Reason:   fmt.Sprintf("bench %s variant %s returned AMBIGUOUS verdict requiring human adjudication", benchID, variant.Name),
			Metadata: map[string]string{"bench_id": benchID, "variant": variant.Name},
			Mode:     snap.Mode,
		})
		if gErr != nil {
			return domain.BenchVariantResult{}, gErr
		}
		gateID = g.ID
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
			CreatedAt: startedAt,
			UpdatedAt: r.now().UTC(),
		}
		r.telemetry.RecordSpan(telemetry.GenAIRunSpan(
			pseudoRun, traceID, "", variant.Provider, variant.Model, 0, 0, benchID, variant.Name, variantVerdict, nil,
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
		DiffBytes:  len(diffPatch),
		Verdict:    variantVerdict,
		GateID:     gateID,
		Scorers:    scorerResults,
		Summary:    summary,
	}, nil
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

	checkoutDir := filepath.Join(checkoutRoot, "repo")
	if _, err := runBenchGit(ctx, "", "clone", "--no-hardlinks", "--quiet", "--no-checkout", snap.Repo, checkoutDir); err != nil {
		return "", nil, security.UpstreamFailedError("failed cloning source repository for bench replay")
	}
	if _, err := runBenchGit(ctx, checkoutDir, "checkout", "--quiet", "--detach", snap.BaseCommit); err != nil {
		return "", nil, security.UpstreamFailedError("failed checking out snapshot base commit")
	}

	if strings.TrimSpace(repoPatch) != "" {
		if _, err := runBenchGitWithStdin(ctx, checkoutDir, []byte(repoPatch), "apply", "--check", "-"); err != nil {
			return "", nil, security.InvalidInputError("variant repo_patch failed git apply verification")
		}
		if _, err := runBenchGitWithStdin(ctx, checkoutDir, []byte(repoPatch), "apply", "-"); err != nil {
			return "", nil, security.InvalidInputError("variant repo_patch failed to apply")
		}
		if _, err := runBenchGit(ctx, checkoutDir, "add", "-A"); err != nil {
			return "", nil, security.InvalidInputError("failed staging variant repo_patch")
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
	cleanupOnErr = false
	return checkoutDir, cleanup, nil
}

func startVariantProxy(configPath, placeholderToken string, backstop *security.SecretBackstop, canary *security.Canary) (string, func(), error) {
	var reg *proxy.Registry
	var mcpProxy *proxy.MCPProxy
	trimmedCfg := strings.TrimSpace(configPath)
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
		if len(cfg.Providers) > 0 {
			reg, err = proxy.BuildRegistry(cfg)
		} else {
			reg, err = proxy.BuildDefaultRegistry(os.Getenv)
		}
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
				PlaceholderToken: placeholderToken,
				Backstop:         backstop,
				Canary:           canary,
			})
			if err != nil {
				return "", nil, err
			}
		}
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
		PlaceholderToken: placeholderToken,
		Backstop:         backstop,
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
