package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/bench"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

type benchReplayOptions struct {
	runID                   string
	variantsPath            string
	repoOverride            string
	runnerName              string
	runnerCmd               []string
	allowHostDowngrade      bool
	allowRemotePrepOverride bool
	scorerCmd               []string
	scorerPassEnv           []string
	variantTimeout          time.Duration
	otlpEndpoint            string
	stateDir                string
	serverURL               string
	tokenEnv                string
	resourceCeilings        resourceCeilingFlags
}

type benchListOptions struct {
	runID     string
	limit     int
	stateDir  string
	serverURL string
	tokenEnv  string
}

type benchShowOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
}

func newBenchCmd(rootOpts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bench",
		Short: "Clean-room A/B replay and three-way verification benchmarking",
	}
	cmd.AddCommand(
		newBenchReplayCmd(rootOpts),
		newBenchListCmd(rootOpts),
		newBenchShowCmd(rootOpts),
	)
	return cmd
}

func newBenchReplayCmd(rootOpts *rootOptions) *cobra.Command {
	var opts benchReplayOptions
	cmd := &cobra.Command{
		Use:   "replay",
		Short: "Replay a historical snapshot across A/B variants inside clean-room checkouts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBenchReplayCmd(cmd, rootOpts, opts)
		},
	}
	cmd.Flags().StringVar(&opts.runID, "run", "", "source run ID with recorded snapshot")
	_ = cmd.MarkFlagRequired("run")
	cmd.Flags().StringVar(&opts.variantsPath, "variants", "", "path to YAML/JSON variants file")
	_ = cmd.MarkFlagRequired("variants")
	cmd.Flags().StringVar(&opts.repoOverride, "repo", "", "optional local git repository path overriding recorded snapshot repo path")
	cmd.Flags().StringVar(&opts.runnerName, "runner", "", "sandbox runner backend (defaults to recorded snapshot runner: docker|direct|command)")
	cmd.Flags().StringArrayVar(&opts.runnerCmd, "runner-cmd", nil, "plugin command argv when --runner=command")
	cmd.Flags().BoolVar(&opts.allowHostDowngrade, "allow-host-downgrade", false, "allow replaying a docker snapshot using host direct runner")
	cmd.Flags().BoolVar(&opts.allowRemotePrepOverride, "allow-remote-prep-override", false, "allow remote snapshot Docker preparation/verify config that differs from local repo at base_commit")
	cmd.Flags().StringArrayVar(&opts.scorerCmd, "scorer-cmd", nil, "optional external oap.plugin.v1 scorer command argv")
	cmd.Flags().StringSliceVar(&opts.scorerPassEnv, "scorer-pass-env", nil, "optional host env vars forwarded to external scorer plugin")
	cmd.Flags().DurationVar(&opts.variantTimeout, "variant-timeout", 0, "optional per-variant replay timeout")
	cmd.Flags().StringVar(&opts.otlpEndpoint, "otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace endpoint (defaults to OAP_OTLP_ENDPOINT)")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL to fetch snapshot and upload benchmark report/diffs")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token when --server is set")
	bindResourceCeilingFlags(cmd, &opts.resourceCeilings)
	return cmd
}

func newBenchListCmd(rootOpts *rootOptions) *cobra.Command {
	var opts benchListOptions
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List recorded A/B benchmark reports",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runBenchListCmd(cmd, rootOpts, opts)
		},
	}
	cmd.Flags().StringVar(&opts.runID, "run", "", "optional source run ID filter")
	cmd.Flags().IntVar(&opts.limit, "limit", 20, "maximum number of reports to return")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	return cmd
}

func newBenchShowCmd(rootOpts *rootOptions) *cobra.Command {
	var opts benchShowOptions
	cmd := &cobra.Command{
		Use:   "show <bench-id>",
		Short: "Inspect a recorded A/B benchmark report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBenchShowCmd(cmd, rootOpts, opts, args[0])
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	return cmd
}

func runBenchReplayCmd(cmd *cobra.Command, rootOpts *rootOptions, opts benchReplayOptions) error {
	backstop := security.NewSecretBackstop()
	canary, err := security.GenerateCanary()
	if err != nil {
		return err
	}
	variants, err := bench.LoadVariantsFile(opts.variantsPath, backstop)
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
			ServiceName: "oap-bench",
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

	sigCtx, stopSig := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	sourceRunID := strings.TrimSpace(opts.runID)
	if _, err := domain.NewRunID(sourceRunID); err != nil {
		return security.InvalidInputError("invalid source run id for bench replay")
	}

	serverURL := strings.TrimSpace(opts.serverURL)
	var (
		st             *store.SQLiteStore
		snap           domain.RunSnapshot
		remoteToken    string
		recordedRepo   string
		scratchDir     string
		keepScratch    bool
		scratchCleanup func()
	)
	if serverURL != "" {
		remoteToken, err = readOptionalEnvToken(opts.tokenEnv)
		if err != nil {
			return err
		}
		if err := doControlRequest(sigCtx, serverURL, remoteToken, http.MethodGet,
			"/api/v1/runs/"+url.PathEscape(sourceRunID)+"/snapshot", nil, &snap); err != nil {
			return err
		}
		recordedRepo = snap.Repo
		var mkErr error
		scratchDir, mkErr = os.MkdirTemp("", "oap-bench-remote-*")
		if mkErr != nil {
			return security.InvalidInputError("cannot create scratch directory for remote bench replay")
		}
		scratchCleanup = func() {
			if !keepScratch {
				_ = os.RemoveAll(scratchDir)
			}
		}
		st, err = store.OpenSQLite(scratchDir, backstop)
		if err != nil {
			scratchCleanup()
			return err
		}
	} else {
		st, err = store.OpenSQLite(opts.stateDir, backstop)
		if err != nil {
			return err
		}
		var snapFound bool
		snap, snapFound, err = st.GetSnapshot(sigCtx, sourceRunID)
		if err != nil {
			_ = st.Close()
			return err
		}
		if !snapFound {
			_ = st.Close()
			return security.InvalidInputError("no snapshot recorded for source run")
		}
		recordedRepo = snap.Repo
	}
	defer func() {
		_ = st.Close()
		if scratchCleanup != nil {
			scratchCleanup()
		}
	}()

	if override := strings.TrimSpace(opts.repoOverride); override != "" {
		absRepo, aerr := filepath.Abs(override)
		if aerr != nil {
			return security.InvalidInputError("cannot resolve --repo path")
		}
		info, serr := os.Stat(absRepo)
		if serr != nil || !info.IsDir() {
			return security.InvalidInputError("--repo path must be an existing directory")
		}
		snap.Repo = absRepo
	}

	// Never blindly trust worker-supplied Docker preparation or verify commands from a
	// remote snapshot: derive preparation config strictly from the operator's trusted local
	// checkout at snap.BaseCommit and fail closed on any discrepancy unless explicitly authorized.
	if serverURL != "" {
		if err := reconcileRemoteSnapshotPrepConfig(sigCtx, &snap, opts.allowRemotePrepOverride, backstop); err != nil {
			return err
		}
	}

	snapRunner := strings.TrimSpace(snap.Runner)
	effectiveRunner := strings.TrimSpace(opts.runnerName)
	if serverURL != "" {
		// Never trust a worker-supplied snapshot to run on the operator host via `direct`
		// unless the operator explicitly opts in with `--allow-host-downgrade`.
		if effectiveRunner == "" {
			if snapRunner == "docker" || snapRunner == "command" {
				effectiveRunner = snapRunner
			} else {
				effectiveRunner = "docker"
			}
		}
		if effectiveRunner == "direct" && !opts.allowHostDowngrade {
			return security.InvalidInputError("remote bench replay refuses host direct runner without --allow-host-downgrade")
		}
	} else {
		if effectiveRunner == "" {
			effectiveRunner = snapRunner
		}
		if effectiveRunner == "" {
			effectiveRunner = "direct"
		}
		if snapRunner != "" && snapRunner != "direct" && effectiveRunner == "direct" && !opts.allowHostDowngrade {
			return security.InvalidInputError("refusing host downgrade from isolated snapshot runner to direct without --allow-host-downgrade")
		}
	}

	hostCeilings, err := resolveResourceCeilings(cmd, opts.resourceCeilings)
	if err != nil {
		return err
	}
	runner, shimBin, err := resolveSandboxRunner(effectiveRunner, opts.runnerCmd, hostCeilings)
	if err != nil {
		return err
	}

	var scorers []bench.Scorer
	if len(opts.scorerCmd) > 0 && strings.TrimSpace(opts.scorerCmd[0]) != "" {
		resolvedScorerCmd := resolveRelativeScorerArgs(opts.scorerCmd)
		scorers = append(scorers, &bench.CommandScorer{
			Command:  resolvedScorerCmd,
			PassEnv:  append([]string(nil), opts.scorerPassEnv...),
			Backstop: backstop,
			Canary:   canary,
		})
	}

	var proxyLauncher func(bench.VariantProxySpec) (string, func(), error)
	if runner.Name() == "docker" && needsSELinuxSPCProxy() {
		proxyLauncher = func(spec bench.VariantProxySpec) (string, func(), error) {
			sockDir, mkErr := os.MkdirTemp("/tmp", "oap-bench-proxy-*")
			if mkErr != nil {
				return "", nil, security.InvalidInputError("cannot create bench proxy socket dir")
			}
			sockPath := filepath.Join(sockDir, "proxy.sock")
			return startSELinuxProxySubprocess(sigCtx, selinuxProxySpec{
				configPath:       spec.ConfigPath,
				placeholderToken: spec.PlaceholderToken,
				usageOutPath:     spec.UsageOutPath,
				choreMode:        spec.Mode == domain.RunModeChore,
				canary:           spec.Canary,
			}, sockDir, sockPath)
		}
	}

	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store:            st,
		Runner:           runner,
		SkipGateEnqueue:  serverURL != "",
		ShimBinaryPath:   shimBin,
		ResourceCeilings: hostCeilings,
		ProxyLauncher:    proxyLauncher,
		Telemetry:        otlpExp,
		Backstop:         backstop,
		Canary:           canary,
	})
	if err != nil {
		return err
	}

	report, err := replayer.Replay(sigCtx, bench.ReplayRequest{
		SourceRunID:    sourceRunID,
		Snapshot:       &snap,
		Variants:       variants,
		Scorers:        scorers,
		VariantTimeout: opts.variantTimeout,
	})
	if err != nil {
		return err
	}
	if serverURL != "" {
		// Preserve completed local replay scratch store across upload assembly and HTTP submission,
		// clearing keepScratch only after the server confirms persistence cleanly.
		keepScratch = true
		if recordedRepo != "" {
			report.Repo = recordedRepo
		}
		variantDiffs := make(map[string][]byte, len(report.Variants))
		for _, v := range report.Variants {
			if v.Status == domain.RunStatusBlocked {
				continue
			}
			patch, found, derr := st.GetBenchVariantDiff(sigCtx, report.ID, v.Variant)
			if derr != nil {
				if scratchDir != "" {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "hint: preserved local replay scratch store at %s (bench_id=%s)\n", scratchDir, report.ID)
				}
				return derr
			}
			if found && len(patch) > 0 {
				variantDiffs[v.Variant] = patch
			}
		}
		var persisted domain.BenchReport
		if err := doControlRequest(sigCtx, serverURL, remoteToken, http.MethodPost, "/api/v1/benchmarks",
			control.BenchmarkUploadRequest{
				Report:       report,
				VariantDiffs: variantDiffs,
			}, &persisted); err != nil {
			if scratchDir != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "hint: preserved local replay scratch store at %s (bench_id=%s)\n", scratchDir, report.ID)
			}
			return err
		}
		if err := persisted.Validate(); err != nil {
			if scratchDir != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "hint: preserved local replay scratch store at %s (bench_id=%s)\n", scratchDir, report.ID)
			}
			return security.UpstreamFailedError("control server returned invalid benchmark report receipt")
		}
		keepScratch = false
		report = persisted
	}
	if otlpExp != nil {
		_ = otlpExp.Flush(context.Background())
	}

	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), report)
	}
	printBenchReportHuman(cmd, report)
	return nil
}

func reconcileRemoteSnapshotPrepConfig(ctx context.Context, snap *domain.RunSnapshot, allowOverride bool, backstop *security.SecretBackstop) error {
	if snap == nil {
		return security.InvalidInputError("remote snapshot is missing")
	}
	repoDir := strings.TrimSpace(snap.Repo)
	baseCommit := strings.TrimSpace(snap.BaseCommit)
	if repoDir == "" || baseCommit == "" || strings.HasPrefix(baseCommit, "-") || strings.ContainsAny(baseCommit, "\r\n\x00 \t") {
		return security.InvalidInputError("remote snapshot repo or base_commit is invalid")
	}
	gitEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	checkCommit := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", repoDir, "cat-file", "-e", baseCommit+"^{commit}") //nolint:gosec // read-only commit check on operator local repo (2026-12-18)
	checkCommit.Env = gitEnv
	if err := checkCommit.Run(); err != nil {
		return security.InvalidInputError("snapshot base_commit not found in local repository")
	}

	var localCfg domain.RepoConfig
	// Resolve .oap.yaml strictly relative to repoDir (supports monorepo subdirectories!) and
	// distinguish a genuinely absent file (exit 0, empty ls-tree output) from git errors.
	lsCmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", repoDir, "ls-tree", "-z", baseCommit, "--", ".oap.yaml") //nolint:gosec // read-only project-relative .oap.yaml inspection at pinned commit (2026-12-18)
	lsCmd.Env = gitEnv
	var lsOut bytes.Buffer
	lsCmd.Stdout = &lsOut
	if err := lsCmd.Run(); err != nil {
		return security.InvalidInputError("cannot inspect local repository config at snapshot base_commit")
	}
	if entry := bytes.TrimSpace(lsOut.Bytes()); len(entry) > 0 {
		fields := strings.Fields(string(entry))
		if len(fields) < 2 || fields[1] != "blob" || fields[0] == "120000" {
			return security.SymlinkBlockedError("local .oap.yaml at snapshot base_commit must be a regular file")
		}
		showCmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", repoDir, "show", baseCommit+":./.oap.yaml") //nolint:gosec // read-only project-relative .oap.yaml load at pinned commit (2026-12-18)
		showCmd.Env = gitEnv
		var stdout bytes.Buffer
		showCmd.Stdout = &stdout
		if err := showCmd.Run(); err != nil {
			return security.InvalidInputError("cannot read local .oap.yaml at snapshot base_commit")
		}
		parsed, err := sandbox.ParseRepoConfig(stdout.Bytes(), backstop)
		if err != nil {
			return err
		}
		localCfg = parsed
	}

	prepMatches := strings.TrimSpace(snap.RepoConfig.Image) == strings.TrimSpace(localCfg.Image) &&
		strings.TrimSpace(snap.RepoConfig.Dockerfile) == strings.TrimSpace(localCfg.Dockerfile) &&
		slices.Equal(snap.RepoConfig.Setup, localCfg.Setup) &&
		strings.TrimSpace(snap.VerifyCmd) == strings.TrimSpace(localCfg.Verify) &&
		snap.RepoConfig.MemoryMB == localCfg.MemoryMB &&
		snap.RepoConfig.CPUs == localCfg.CPUs &&
		strings.TrimSpace(snap.RepoConfig.VerifyTimeout) == strings.TrimSpace(localCfg.VerifyTimeout)

	if !prepMatches && !allowOverride {
		return security.GateBlockedError("remote snapshot preparation or verify config disagrees with local repository at base_commit")
	}
	if !allowOverride {
		snap.RepoConfig.Image = localCfg.Image
		snap.RepoConfig.Dockerfile = localCfg.Dockerfile
		snap.RepoConfig.Setup = append([]string(nil), localCfg.Setup...)
		snap.RepoConfig.MemoryMB = localCfg.MemoryMB
		snap.RepoConfig.CPUs = localCfg.CPUs
		snap.RepoConfig.VerifyTimeout = localCfg.VerifyTimeout
		snap.VerifyCmd = localCfg.Verify
	}
	return nil
}

func resolveRelativeScorerArgs(argv []string) []string {
	out := append([]string(nil), argv...)
	for i, arg := range out {
		trimmed := strings.TrimSpace(arg)
		if trimmed == "" || filepath.IsAbs(trimmed) {
			continue
		}
		if i == 0 {
			if strings.ContainsRune(trimmed, filepath.Separator) || strings.ContainsRune(trimmed, '/') {
				if abs, err := filepath.Abs(trimmed); err == nil {
					out[i] = abs
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			continue
		}
		if st, err := os.Stat(trimmed); err == nil && !st.IsDir() {
			if abs, err := filepath.Abs(trimmed); err == nil {
				out[i] = abs
			}
		}
	}
	return out
}

func runBenchListCmd(cmd *cobra.Command, rootOpts *rootOptions, opts benchListOptions) error {
	var (
		reports []domain.BenchReport
		err     error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		q := url.Values{}
		if opts.limit > 0 {
			q.Set("limit", strconv.Itoa(opts.limit))
		}
		if r := strings.TrimSpace(opts.runID); r != "" {
			q.Set("run_id", r)
		}
		apiPath := "/api/v1/benchmarks"
		if enc := q.Encode(); enc != "" {
			apiPath += "?" + enc
		}
		err = doControlRequest(cmd.Context(), opts.serverURL, token, "GET", apiPath, nil, &reports)
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()
		reports, err = st.ListBenchReports(cmd.Context(), opts.runID, opts.limit)
	}
	if err != nil {
		return err
	}
	if reports == nil {
		reports = []domain.BenchReport{}
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), reports)
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tSOURCE_RUN\tOVERALL\tVARIANTS\tBASE_COMMIT\tCREATED_AT")
	for _, r := range reports {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
			r.ID, r.SourceRunID, r.OverallVerdict, len(r.Variants), r.BaseCommit, r.CreatedAt.Format(time.RFC3339))
	}
	return tw.Flush()
}

func runBenchShowCmd(cmd *cobra.Command, rootOpts *rootOptions, opts benchShowOptions, benchID string) error {
	trimmedID := strings.TrimSpace(benchID)
	var (
		report domain.BenchReport
		err    error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		err = doControlRequest(cmd.Context(), opts.serverURL, token, "GET", "/api/v1/benchmarks/"+url.PathEscape(trimmedID), nil, &report)
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()
		var found bool
		report, found, err = st.GetBenchReport(cmd.Context(), trimmedID)
		if err == nil && !found {
			return security.InvalidInputError("bench report not found")
		}
	}
	if err != nil {
		return err
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), report)
	}
	printBenchReportHuman(cmd, report)
	return nil
}

func printBenchReportHuman(cmd *cobra.Command, report domain.BenchReport) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap bench %s (source=%s base=%s overall=%s)\n",
		report.ID, report.SourceRunID, report.BaseCommit, report.OverallVerdict)
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "VARIANT\tHARNESS\tMODEL\tVERDICT\tEXIT\tDURATION_MS\tDIFF_B\tGATE")
	for _, v := range report.Variants {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
			v.Variant, v.Harness, v.Model, v.Verdict, v.ExitCode, v.DurationMS, v.DiffBytes, v.GateID)
	}
	_ = tw.Flush()
}
