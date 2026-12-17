package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os/signal"
	"strconv"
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
	stateDir  string
	serverURL string
	tokenEnv  string
	limit     int
}

type logsOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
	follow    bool
}

type diffOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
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
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().IntVar(&opts.limit, "limit", 20, "maximum number of runs to return")
	return cmd
}

func runListRunsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts runsOptions) error {
	var (
		runs []domain.Run
		err  error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		apiPath := "/api/v1/runs"
		if opts.limit > 0 {
			apiPath += "?limit=" + strconv.Itoa(opts.limit)
		}
		err = doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, apiPath, nil, &runs)
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()
		runs, err = st.ListRuns(cmd.Context(), opts.limit)
	}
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
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().BoolVarP(&opts.follow, "follow", "f", false, "follow events until the run completes")
	return cmd
}

func runLogsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts logsOptions, runID string) error {
	if strings.TrimSpace(opts.serverURL) != "" {
		return runRemoteLogsCmd(cmd, rootOpts, opts, runID)
	}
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
		if !found || run.Status.IsTerminal() {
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

func runRemoteLogsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts logsOptions, runID string) error {
	token, err := readOptionalEnvToken(opts.tokenEnv)
	if err != nil {
		return err
	}
	runPath := "/api/v1/runs/" + url.PathEscape(runID)
	eventsPath := runPath + "/events"

	var run domain.Run
	if err := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, runPath, nil, &run); err != nil {
		return err
	}
	if !opts.follow || run.Status.IsTerminal() {
		events, perr := fetchAllRemoteEventsPaginated(cmd.Context(), opts.serverURL, token, eventsPath, 0)
		if perr != nil {
			return perr
		}
		if rootOpts.jsonOutput {
			if opts.follow {
				enc := json.NewEncoder(cmd.OutOrStdout())
				for _, ev := range events {
					if err := enc.Encode(ev); err != nil {
						return err
					}
				}
				return nil
			}
			return writeJSON(cmd.OutOrStdout(), events)
		}
		for _, ev := range events {
			printLogLine(cmd, ev)
		}
		return nil
	}

	followCtx, stopFollow := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stopFollow()

	streamCtx, cancelStream := context.WithCancel(followCtx)
	defer cancelStream()

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-ticker.C:
				var cur domain.Run
				if err := doControlRequest(streamCtx, opts.serverURL, token, http.MethodGet, runPath, nil, &cur); err == nil && cur.Status.IsTerminal() {
					// Give SSE writer a brief window to flush final events before closing stream.
					select {
					case <-time.After(120 * time.Millisecond):
					case <-streamCtx.Done():
					}
					cancelStream()
					return
				}
			}
		}
	}()

	ndjsonEnc := json.NewEncoder(cmd.OutOrStdout())
	emit := func(ev domain.Event) error {
		if rootOpts.jsonOutput {
			return ndjsonEnc.Encode(ev)
		}
		printLogLine(cmd, ev)
		return nil
	}

	var (
		lastSeq   int64
		streamErr error
		terminal  bool
	)
	const maxStreamRetries = 5
	for attempt := 0; attempt <= maxStreamRetries; attempt++ {
		nextSeq, serr := streamControlEvents(streamCtx, opts.serverURL, token, runID, lastSeq, emit)
		if nextSeq > lastSeq {
			lastSeq = nextSeq
		}
		if followCtx.Err() != nil {
			cancelStream()
			<-watchDone
			return nil
		}
		var cur domain.Run
		if rerr := doControlRequest(followCtx, opts.serverURL, token, http.MethodGet, runPath, nil, &cur); rerr == nil && cur.Status.IsTerminal() {
			terminal = true
			streamErr = nil
			break
		}
		streamErr = serr
		if attempt == maxStreamRetries {
			break
		}
		timer := time.NewTimer(150 * time.Millisecond)
		select {
		case <-streamCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if streamCtx.Err() != nil {
			var curCheck domain.Run
			if rerr := doControlRequest(context.Background(), opts.serverURL, token, http.MethodGet, runPath, nil, &curCheck); rerr == nil && curCheck.Status.IsTerminal() {
				terminal = true
				streamErr = nil
			}
			break
		}
	}
	cancelStream()
	<-watchDone
	if !terminal && followCtx.Err() == nil {
		if streamErr != nil {
			return streamErr
		}
		return security.UpstreamFailedError("remote log stream disconnected before run completed")
	}

	// Final paginated catch-up read so arbitrarily large transcripts (>4 MiB) never truncate.
	tail, terr := fetchAllRemoteEventsPaginated(context.Background(), opts.serverURL, token, eventsPath, lastSeq)
	if terr != nil {
		return terr
	}
	for _, ev := range tail {
		if ev.Seq > lastSeq {
			if eerr := emit(ev); eerr != nil {
				return eerr
			}
			lastSeq = ev.Seq
		}
	}
	return nil
}

func fetchAllRemoteEventsPaginated(ctx context.Context, serverURL, token, eventsPath string, afterSeq int64) ([]domain.Event, error) {
	pageSize := 32
	out := make([]domain.Event, 0)
	cursor := afterSeq
	for {
		var page []domain.Event
		reqPath := fmt.Sprintf("%s?after_seq=%d&limit=%d", eventsPath, cursor, pageSize)
		err := doControlRequest(ctx, serverURL, token, http.MethodGet, reqPath, nil, &page)
		if errors.Is(err, errControlResponseTooLarge) && pageSize > 1 {
			pageSize /= 2
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			return out, nil
		}
		advanced := false
		for _, ev := range page {
			if ev.Seq > cursor {
				out = append(out, ev)
				cursor = ev.Seq
				advanced = true
			}
		}
		if !advanced {
			return out, nil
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
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	return cmd
}

func runDiffCmd(cmd *cobra.Command, rootOpts *rootOptions, opts diffOptions, runID string) error {
	var (
		run     domain.Run
		patch   []byte
		hasDiff bool
		err     error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		runPath := "/api/v1/runs/" + url.PathEscape(runID)
		if err = doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, runPath, nil, &run); err != nil {
			return err
		}
		if run.Status == domain.RunStatusBlocked {
			return security.PathDeniedError("run diff blocked by host security policy")
		}
		statusCode, rawPatch, derr := doControlRawRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, runPath+"/diff")
		if derr != nil {
			return derr
		}
		if statusCode == http.StatusOK && len(rawPatch) > 0 {
			patch = rawPatch
			hasDiff = true
		}
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()

		var found bool
		run, found, err = st.GetRun(cmd.Context(), runID)
		if err != nil {
			return err
		}
		if !found {
			return security.InvalidInputError("run not found")
		}
		if run.Status == domain.RunStatusBlocked {
			return security.PathDeniedError("run diff blocked by host security policy")
		}
		patch, hasDiff, err = st.GetDiff(cmd.Context(), runID)
		if err != nil {
			return err
		}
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
