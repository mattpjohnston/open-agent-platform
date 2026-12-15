package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/bench"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

type benchReplayOptions struct {
	runID          string
	variantsPath   string
	runnerName     string
	runnerCmd      []string
	scorerCmd      []string
	scorerPassEnv  []string
	variantTimeout time.Duration
	otlpEndpoint   string
	stateDir       string
}

type benchListOptions struct {
	runID    string
	limit    int
	stateDir string
}

type benchShowOptions struct {
	stateDir string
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
	cmd.Flags().StringVar(&opts.runnerName, "runner", "direct", "sandbox runner backend (direct|docker|command)")
	cmd.Flags().StringArrayVar(&opts.runnerCmd, "runner-cmd", nil, "plugin command argv when --runner=command")
	cmd.Flags().StringArrayVar(&opts.scorerCmd, "scorer-cmd", nil, "optional external oap.plugin.v1 scorer command argv")
	cmd.Flags().StringSliceVar(&opts.scorerPassEnv, "scorer-pass-env", nil, "optional host env vars forwarded to external scorer plugin")
	cmd.Flags().DurationVar(&opts.variantTimeout, "variant-timeout", 0, "optional per-variant replay timeout")
	cmd.Flags().StringVar(&opts.otlpEndpoint, "otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace endpoint (defaults to OAP_OTLP_ENDPOINT)")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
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
	return cmd
}

func runBenchReplayCmd(cmd *cobra.Command, rootOpts *rootOptions, opts benchReplayOptions) error {
	backstop := security.NewSecretBackstop()
	variants, err := bench.LoadVariantsFile(opts.variantsPath, backstop)
	if err != nil {
		return err
	}

	runner, shimBin, err := resolveSandboxRunner(opts.runnerName, opts.runnerCmd)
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

	st, err := store.OpenSQLite(opts.stateDir, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var scorers []bench.Scorer
	if len(opts.scorerCmd) > 0 && strings.TrimSpace(opts.scorerCmd[0]) != "" {
		scorers = append(scorers, &bench.CommandScorer{
			Command:  append([]string(nil), opts.scorerCmd...),
			PassEnv:  append([]string(nil), opts.scorerPassEnv...),
			Backstop: backstop,
		})
	}

	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store:          st,
		Runner:         runner,
		ShimBinaryPath: shimBin,
		Telemetry:      otlpExp,
		Backstop:       backstop,
	})
	if err != nil {
		return err
	}

	report, err := replayer.Replay(cmd.Context(), bench.ReplayRequest{
		SourceRunID:    strings.TrimSpace(opts.runID),
		Variants:       variants,
		Scorers:        scorers,
		VariantTimeout: opts.variantTimeout,
	})
	if err != nil {
		return err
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

func runBenchListCmd(cmd *cobra.Command, rootOpts *rootOptions, opts benchListOptions) error {
	st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	fetchLimit := opts.limit
	runFilter := strings.TrimSpace(opts.runID)
	if runFilter != "" && fetchLimit > 0 && fetchLimit < 200 {
		fetchLimit = 200
	}
	allReports, err := st.ListBenchReports(cmd.Context(), fetchLimit)
	if err != nil {
		return err
	}
	reports := allReports
	if runFilter != "" {
		reports = make([]domain.BenchReport, 0, len(allReports))
		for _, r := range allReports {
			if r.SourceRunID != runFilter {
				continue
			}
			reports = append(reports, r)
			if opts.limit > 0 && len(reports) >= opts.limit {
				break
			}
		}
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
	st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	report, found, err := st.GetBenchReport(cmd.Context(), strings.TrimSpace(benchID))
	if err != nil {
		return err
	}
	if !found {
		return security.InvalidInputError("bench report not found")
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
