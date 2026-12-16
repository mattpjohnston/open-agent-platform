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
}

func newWorkersCmd(rootOpts *rootOptions) *cobra.Command {
	var opts workersOptions
	cmd := &cobra.Command{
		Use:   "workers",
		Short: "List connected outbound workers on a remote oap server",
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
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\n",
					w.ID, w.Status, w.ActiveRuns, w.MaxConcurrent, formatWorkerLabelSummary(w.Labels), w.LastHeartbeatAt.UTC().Format(time.RFC3339))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&opts.serverURL, "server", "http://127.0.0.1:8080", "remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	return cmd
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
		Use:   "cancel <run-id>",
		Short: "Request cancellation of a queued or running job on a remote oap server",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(opts.serverURL) == "" {
				return security.InvalidInputError("cancel requires --server")
			}
			token, err := readOptionalEnvToken(opts.tokenEnv)
			if err != nil {
				return err
			}
			runID := strings.TrimSpace(args[0])
			var updated domain.Run
			if err := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodPost,
				"/api/v1/runs/"+url.PathEscape(runID)+"/cancel", nil, &updated); err != nil {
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
	return cmd
}
