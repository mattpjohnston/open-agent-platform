package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type workersOptions struct {
	serverURL string
	tokenEnv  string
}

type cancelOptions struct {
	serverURL string
	tokenEnv  string
	runID     string
}

func newWorkersCmd(rootOpts *rootOptions) *cobra.Command {
	var opts workersOptions
	cmd := &cobra.Command{
		Use:   "workers",
		Short: "List or drain connected outbound workers on a remote oap server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.serverURL) == "" {
				return security.InvalidInputError("workers requires --server")
			}
			token, err := readOptionalEnvToken(opts.tokenEnv)
			if err != nil {
				return err
			}
			var workers []domain.WorkerInfo
			if err := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, "/api/v1/workers", nil, &workers); err != nil {
				return err
			}
			if workers == nil {
				workers = []domain.WorkerInfo{}
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), workers)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "WORKER_ID\tSTATUS\tACTIVE\tMAX\tLABELS\tLAST_HEARTBEAT")
			for _, w := range workers {
				status := w.Status
				if w.Draining && status != "draining" {
					status = "draining"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\n",
					w.ID, status, w.ActiveRuns, w.MaxConcurrent, formatWorkerLabelSummary(w.Labels), w.LastHeartbeatAt.UTC().Format(time.RFC3339))
			}
			return tw.Flush()
		},
	}
	cmd.PersistentFlags().StringVar(&opts.serverURL, "server", "http://127.0.0.1:8080", "remote oap server URL")
	cmd.PersistentFlags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")

	cmd.AddCommand(
		newWorkersDrainSubcmd(rootOpts, &opts, true),
		newWorkersDrainSubcmd(rootOpts, &opts, false),
	)
	return cmd
}

func newWorkersDrainSubcmd(rootOpts *rootOptions, opts *workersOptions, draining bool) *cobra.Command {
	verb := "drain"
	short := "Mark a worker draining so it finishes active leases without accepting new runs"
	if !draining {
		verb = "undrain"
		short = "Clear draining state on a worker so it resumes accepting new runs"
	}
	return &cobra.Command{
		Use:   verb + " <worker-id>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(opts.serverURL) == "" {
				return security.InvalidInputError("workers requires --server")
			}
			wid, err := domain.NewWorkerID(strings.TrimSpace(args[0]))
			if err != nil {
				return security.InvalidInputError("invalid worker id")
			}
			token, err := readOptionalEnvToken(opts.tokenEnv)
			if err != nil {
				return err
			}
			var updated domain.WorkerInfo
			apiPath := "/api/v1/workers/" + url.PathEscape(wid.String()) + "/" + verb
			if err := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodPost, apiPath, nil, &updated); err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), updated)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap workers %s %s: status=%s draining=%v active_runs=%d\n",
				verb, updated.ID, updated.Status, updated.Draining, updated.ActiveRuns)
			return nil
		},
	}
}

func formatWorkerLabelSummary(labels map[string]string) string {
	if len(labels) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+labels[k])
	}
	return strings.Join(parts, ",")
}

func newCancelCmd(rootOpts *rootOptions) *cobra.Command {
	var opts cancelOptions
	cmd := &cobra.Command{
		Use:   "cancel [flags] [run-id]",
		Short: "Request cancellation of a queued or running job on a remote oap server",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(opts.serverURL) == "" {
				return security.InvalidInputError("cancel requires --server")
			}
			runFlagSet := cmd.Flags().Changed("run")
			if runFlagSet && len(args) > 0 {
				return security.InvalidInputError("cannot specify both --run and positional <run-id>")
			}
			var rawRunID string
			switch {
			case runFlagSet:
				rawRunID = strings.TrimSpace(opts.runID)
			case len(args) == 1:
				rawRunID = strings.TrimSpace(args[0])
			default:
				return security.InvalidInputError("valid run id is required (--run or positional <run-id>)")
			}
			rid, err := domain.NewRunID(rawRunID)
			if err != nil {
				return security.InvalidInputError("valid run id is required (--run or positional <run-id>)")
			}
			token, err := readOptionalEnvToken(opts.tokenEnv)
			if err != nil {
				return err
			}
			var updated domain.Run
			if err := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodPost,
				"/api/v1/runs/"+url.PathEscape(rid.String())+"/cancel", nil, &updated); err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), updated)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap cancel %s: status=%s\n", updated.ID, updated.Status)
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.serverURL, "server", "http://127.0.0.1:8080", "remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&opts.runID, "run", "", "target run identifier")
	return cmd
}
