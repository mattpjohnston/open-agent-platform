package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type runsOptions struct {
	stateDir string
	limit    int
}

type logsOptions struct {
	stateDir string
	follow   bool
}

type diffOptions struct {
	stateDir string
}

type diffResultInfo struct {
	RunID   string           `json:"run_id"`
	Status  domain.RunStatus `json:"status"`
	HasDiff bool             `json:"has_diff"`
	Diff    string           `json:"diff"`
}

func newRunsCmd(rootOpts *rootOptions) *cobra.Command {
	var opts runsOptions
	cmd := &cobra.Command{
		Use:   "runs",
		Short: "List recent sandboxed runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runListRunsCmd(cmd, rootOpts, opts)
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().IntVar(&opts.limit, "limit", 20, "maximum number of runs to return")
	return cmd
}

func runListRunsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts runsOptions) error {
	st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	runs, err := st.ListRuns(cmd.Context(), opts.limit)
	if err != nil {
		return err
	}
	if runs == nil {
		runs = []domain.Run{}
	}

	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), runs)
	}

	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "RUN_ID\tMODE\tSTATUS\tRUNNER\tHARNESS\tEXIT\tCREATED")
	for _, r := range runs {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			r.ID, r.Mode, r.Status, r.Runner, r.Harness, r.ExitCode, r.CreatedAt.UTC().Format(time.RFC3339))
	}
	return tw.Flush()
}

func newLogsCmd(rootOpts *rootOptions) *cobra.Command {
	var opts logsOptions
	cmd := &cobra.Command{
		Use:   "logs <run-id>",
		Short: "Print or follow event logs for a run",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLogsCmd(cmd, rootOpts, opts, args[0])
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().BoolVarP(&opts.follow, "follow", "f", false, "follow events until the run completes")
	return cmd
}

func runLogsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts logsOptions, runID string) error {
	st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	run, found, err := st.GetRun(cmd.Context(), runID)
	if err != nil {
		return err
	}
	if !found {
		return security.InvalidInputError("run not found")
	}

	if !opts.follow {
		events, err := st.ListEvents(cmd.Context(), runID, 0)
		if err != nil {
			return err
		}
		if events == nil {
			events = []domain.Event{}
		}
		if rootOpts.jsonOutput {
			return writeJSON(cmd.OutOrStdout(), events)
		}
		for _, ev := range events {
			printLogLine(cmd, ev)
		}
		return nil
	}

	followCtx, stopFollow := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stopFollow()

	var afterSeq int64
	ndjsonEnc := json.NewEncoder(cmd.OutOrStdout())
	for {
		events, err := st.ListEvents(followCtx, runID, afterSeq)
		if err != nil {
			if followCtx.Err() != nil {
				return nil
			}
			return err
		}
		for _, ev := range events {
			if rootOpts.jsonOutput {
				if err := ndjsonEnc.Encode(ev); err != nil {
					return err
				}
			} else {
				printLogLine(cmd, ev)
			}
			if ev.Seq > afterSeq {
				afterSeq = ev.Seq
			}
		}

		run, found, err = st.GetRun(followCtx, runID)
		if err != nil {
			if followCtx.Err() != nil {
				return nil
			}
			return err
		}
		if !found || isTerminalRunStatus(run.Status) {
			// Perform one final catch-up read so any event written right before terminal UpdateRun is emitted.
			tail, terr := st.ListEvents(context.Background(), runID, afterSeq)
			if terr != nil {
				return terr
			}
			for _, ev := range tail {
				if rootOpts.jsonOutput {
					if err := ndjsonEnc.Encode(ev); err != nil {
						return err
					}
				} else {
					printLogLine(cmd, ev)
				}
			}
			return nil
		}

		select {
		case <-followCtx.Done():
			return nil
		case <-time.After(75 * time.Millisecond):
		}
	}
}

func newDiffCmd(rootOpts *rootOptions) *cobra.Command {
	var opts diffOptions
	cmd := &cobra.Command{
		Use:   "diff <run-id>",
		Short: "Inspect the host-verified git patch produced by a run",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDiffCmd(cmd, rootOpts, opts, args[0])
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	return cmd
}

func runDiffCmd(cmd *cobra.Command, rootOpts *rootOptions, opts diffOptions, runID string) error {
	st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	run, found, err := st.GetRun(cmd.Context(), runID)
	if err != nil {
		return err
	}
	if !found {
		return security.InvalidInputError("run not found")
	}
	if run.Status == domain.RunStatusBlocked {
		return security.PathDeniedError("run diff blocked by host security policy")
	}

	patch, hasDiff, err := st.GetDiff(cmd.Context(), runID)
	if err != nil {
		return err
	}

	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), diffResultInfo{
			RunID:   runID,
			Status:  run.Status,
			HasDiff: hasDiff,
			Diff:    string(patch),
		})
	}
	if !hasDiff || len(patch) == 0 {
		return nil
	}
	_, err = cmd.OutOrStdout().Write(patch)
	return err
}

func printLogLine(cmd *cobra.Command, ev domain.Event) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s [%d] %s: %s\n",
		ev.Timestamp.UTC().Format(time.RFC3339), ev.Seq, ev.Type, strings.TrimRight(ev.Summary, "\r\n"))
}

func isTerminalRunStatus(s domain.RunStatus) bool {
	switch s {
	case domain.RunStatusSucceeded, domain.RunStatusFailed, domain.RunStatusCancelled, domain.RunStatusBlocked:
		return true
	default:
		return false
	}
}
