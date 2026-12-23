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

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type runsOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
	limit     int
	status    string
	mode      string
	repo      string
	cursor    string
	paginated bool
}

type logsOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
	follow    bool
	afterSeq  int64
}

type showOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
}

type runShowInfo struct {
	Run                domain.Run    `json:"run"`
	Worker             string        `json:"worker"`
	ExitKnown          bool          `json:"exit_known"`
	LatestSeq          int64         `json:"latest_seq"`
	ChangesStatus      string        `json:"changes_status"`
	DiffBytes          int           `json:"diff_bytes"`
	VerificationStatus string        `json:"verification_status"`
	PendingGates       []domain.Gate `json:"pending_gates"`
	ViewerURL          string        `json:"viewer_url,omitempty"`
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
	cmd.Flags().StringVar(&opts.status, "status", "", "optional run status filter (pending|running|succeeded|failed|cancelled|blocked)")
	cmd.Flags().StringVar(&opts.mode, "mode", "", "optional run mode filter (craft|chore)")
	cmd.Flags().StringVar(&opts.repo, "repo", "", "optional exact repository filter")
	cmd.Flags().StringVar(&opts.cursor, "cursor", "", "optional keyset pagination cursor from a previous page")
	cmd.Flags().BoolVar(&opts.paginated, "paginated", false, "emit paginated JSON envelope ({runs, next_cursor, has_more}) when combined with --json")
	return cmd
}

func runListRunsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts runsOptions) error {
	statusFilter := domain.RunStatus(strings.TrimSpace(opts.status))
	if statusFilter != "" && !statusFilter.Valid() {
		return security.InvalidInputError("invalid --status filter")
	}
	modeFilter := domain.RunMode(strings.TrimSpace(opts.mode))
	if modeFilter != "" && !modeFilter.Valid() {
		return security.InvalidInputError("invalid --mode filter")
	}
	repoFilter := strings.TrimSpace(opts.repo)
	cursor := strings.TrimSpace(opts.cursor)
	isRemote := strings.TrimSpace(opts.serverURL) != ""
	useFilterOrCursor := statusFilter != "" || modeFilter != "" || repoFilter != "" || cursor != "" || opts.paginated

	if opts.limit < 0 {
		return security.InvalidInputError("invalid runs --limit (must be non-negative)")
	}
	if (isRemote || useFilterOrCursor) && opts.limit > 500 {
		return security.InvalidInputError("invalid runs --limit (must be 1..500)")
	}
	if useFilterOrCursor && opts.limit == 0 {
		opts.limit = 20
	}

	var (
		runs       []domain.Run
		hasMore    bool
		nextCursor string
		err        error
	)
	if isRemote {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		q := url.Values{}
		if opts.limit > 0 || cmd.Flags().Changed("limit") {
			q.Set("limit", strconv.Itoa(opts.limit))
		}
		if statusFilter != "" {
			q.Set("status", string(statusFilter))
		}
		if modeFilter != "" {
			q.Set("mode", string(modeFilter))
		}
		if repoFilter != "" {
			q.Set("repo", repoFilter)
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		apiPath := "/api/v1/runs"
		if encoded := q.Encode(); encoded != "" {
			apiPath += "?" + encoded
		}
		var hdrs http.Header
		hdrs, err = doControlRequestWithHeaders(cmd.Context(), opts.serverURL, token, http.MethodGet, apiPath, nil, &runs)
		if err == nil {
			rawHasMore := strings.TrimSpace(hdrs.Get("X-OAP-Has-More"))
			if useFilterOrCursor && rawHasMore == "" {
				return security.InvalidInputError("remote control server does not support server-side run filtering or keyset pagination")
			}
			hasMore = strings.EqualFold(rawHasMore, "true")
			nextCursor = strings.TrimSpace(hdrs.Get("X-OAP-Next-Cursor"))
		}
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()
		if useFilterOrCursor || (opts.limit >= 1 && opts.limit <= 500) {
			filter := store.RunFilter{
				Status: statusFilter,
				Mode:   modeFilter,
				Repo:   repoFilter,
				Limit:  opts.limit,
			}
			if cursor != "" {
				ns, cid, cerr := control.DecodeKeysetCursor(cursor)
				if cerr != nil {
					return cerr
				}
				filter.HasCursor = true
				filter.BeforeCreatedAtNs = ns
				filter.BeforeID = cid
			}
			runs, hasMore, err = st.ListRunsPage(cmd.Context(), filter)
			if err == nil && hasMore && len(runs) > 0 {
				last := runs[len(runs)-1]
				nextCursor = control.EncodeKeysetCursor(last.CreatedAt.UTC().UnixNano(), last.ID)
			}
		} else {
			runs, err = st.ListRuns(cmd.Context(), opts.limit)
		}
	}
	if err != nil {
		return err
	}
	if runs == nil {
		runs = []domain.Run{}
	}

	if rootOpts.jsonOutput {
		if opts.paginated {
			return writeJSON(cmd.OutOrStdout(), map[string]any{
				"runs":        runs,
				"next_cursor": nextCursor,
				"has_more":    hasMore,
			})
		}
		return writeJSON(cmd.OutOrStdout(), runs)
	}

	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "RUN_ID\tMODE\tSTATUS\tWORKER\tRUNNER\tHARNESS\tEXIT\tCREATED")
	for _, r := range runs {
		worker := strings.TrimSpace(r.WorkerID)
		if worker == "" {
			worker = "-"
		}
		runner := strings.TrimSpace(r.Runner)
		if runner == "" {
			runner = "-"
		}
		exitCol := "-"
		if hasKnownExitCode(r) {
			exitCol = strconv.Itoa(r.ExitCode)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Mode, r.Status, worker, runner, r.Harness, exitCol, r.CreatedAt.UTC().Format(time.RFC3339))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if hasMore && nextCursor != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "next_cursor: %s\n", nextCursor)
	}
	return nil
}

func newShowCmd(rootOpts *rootOptions) *cobra.Command {
	var opts showOptions
	cmd := &cobra.Command{
		Use:   "show <run-id>",
		Short: "Inspect a run's worker, event cursor, changes, verification, and pending decisions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runShowCmd(cmd, rootOpts, opts, args[0])
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	return cmd
}

func isVerifyFailureSummary(summary string) bool {
	switch strings.TrimSpace(summary) {
	case "verification failed", "verification modified tracked files", "verification violated workspace security policy":
		return true
	default:
		return false
	}
}

func deriveVerificationStatus(run domain.Run, events []domain.Event) string {
	if run.Status == domain.RunStatusBlocked {
		return "blocked"
	}
	if run.Status == domain.RunStatusFailed && isVerifyFailureSummary(run.Summary) {
		return "failed"
	}
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		switch ev.Type {
		case "verify.failed":
			return "failed"
		case "verify.finished":
			if codeRaw := strings.TrimSpace(ev.Metadata["exit_code"]); codeRaw != "" {
				if codeRaw == "0" {
					return "passed"
				}
				return "failed"
			}
			if strings.Contains(ev.Summary, "exited with code 0") {
				return "passed"
			}
			return "failed"
		case "verify.started", "verify.output":
			if run.Status.IsTerminal() {
				return "incomplete"
			}
			return "running"
		}
	}
	if run.Status.IsTerminal() {
		return "unknown"
	}
	return "not_run"
}

func hasKnownExitCode(run domain.Run) bool {
	if !run.Status.IsTerminal() {
		return false
	}
	if run.Status == domain.RunStatusSucceeded {
		return true
	}
	return run.ExitCode != 0
}

func sanitizeDisplayServerURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.RawPath = ""
	u.Path = strings.TrimRight(u.Path, "/")
	return strings.TrimRight(u.String(), "/")
}

func shellQuoteArg(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		isSafe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '@'
		if !isSafe {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func runShowCmd(cmd *cobra.Command, rootOpts *rootOptions, opts showOptions, runID string) error {
	rid, err := domain.NewRunID(strings.TrimSpace(runID))
	if err != nil {
		return security.InvalidInputError("invalid run id")
	}
	var (
		run              domain.Run
		events           []domain.Event
		patch            []byte
		hasDiff          bool
		diffBlocked      bool
		gates            []domain.Gate
		viewerURL        string
		displayServerURL string
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		displayServerURL = sanitizeDisplayServerURL(opts.serverURL)
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		runPath := "/api/v1/runs/" + url.PathEscape(rid.String())
		if err := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, runPath, nil, &run); err != nil {
			return err
		}
		events, err = fetchAllRemoteEventsPaginated(cmd.Context(), opts.serverURL, token, runPath+"/events", 0, !run.Status.IsTerminal())
		if err != nil {
			return err
		}
		if run.Status == domain.RunStatusBlocked {
			diffBlocked = true
		} else {
			statusCode, rawPatch, derr := doControlRawRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, runPath+"/diff")
			switch {
			case statusCode == http.StatusForbidden && errors.Is(derr, security.ErrPathDenied):
				diffBlocked = true
			case derr != nil:
				return derr
			case statusCode == http.StatusOK && len(rawPatch) > 0:
				patch = rawPatch
				hasDiff = true
			}
		}
		if gerr := doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, "/api/v1/gates?run_id="+url.QueryEscape(rid.String()), nil, &gates); gerr != nil {
			return gerr
		}
		if displayServerURL != "" {
			viewerURL = displayServerURL + "/runs/" + url.PathEscape(rid.String())
		}
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()
		var found bool
		run, found, err = st.GetRun(cmd.Context(), rid.String())
		if err != nil {
			return err
		}
		if !found {
			return security.InvalidInputError("run not found")
		}
		events, err = st.ListEvents(cmd.Context(), rid.String(), 0)
		if err != nil {
			return err
		}
		if run.Status == domain.RunStatusBlocked {
			diffBlocked = true
		} else {
			patch, hasDiff, err = st.GetDiff(cmd.Context(), rid.String())
			if err != nil {
				return err
			}
		}
		gates, err = st.ListGates(cmd.Context(), store.GateFilter{RunID: rid.String(), Decision: domain.GateDecisionPending})
		if err != nil {
			return err
		}
	}

	var latestSeq int64
	for _, ev := range events {
		if ev.Seq > latestSeq {
			latestSeq = ev.Seq
		}
	}
	if viewerURL != "" && latestSeq > 0 {
		viewerURL += "#seq=" + strconv.FormatInt(latestSeq, 10)
	}
	pendingGates := make([]domain.Gate, 0)
	for _, g := range gates {
		if g.Decision == domain.GateDecisionPending {
			pendingGates = append(pendingGates, g)
		}
	}
	changesStatus := "none"
	switch {
	case diffBlocked:
		changesStatus = "blocked"
	case hasDiff && len(patch) > 0:
		changesStatus = "present"
	}
	worker := strings.TrimSpace(run.WorkerID)
	if worker == "" {
		worker = "unassigned"
	}
	info := runShowInfo{
		Run:                run,
		Worker:             worker,
		ExitKnown:          hasKnownExitCode(run),
		LatestSeq:          latestSeq,
		ChangesStatus:      changesStatus,
		DiffBytes:          len(patch),
		VerificationStatus: deriveVerificationStatus(run, events),
		PendingGates:       pendingGates,
		ViewerURL:          viewerURL,
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), info)
	}

	runnerLabel := strings.TrimSpace(run.Runner)
	if runnerLabel == "" {
		runnerLabel = "-"
	}
	exitLabel := "-"
	if info.ExitKnown {
		exitLabel = strconv.Itoa(run.ExitCode)
	}
	changesLabel := changesStatus
	if changesStatus == "present" {
		changesLabel = fmt.Sprintf("present (%d bytes)", info.DiffBytes)
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Run           %s\n", run.ID)
	_, _ = fmt.Fprintf(out, "Repository    %s\n", run.Repo)
	_, _ = fmt.Fprintf(out, "Mode          %s\n", run.Mode)
	_, _ = fmt.Fprintf(out, "Status        %s\n", run.Status)
	_, _ = fmt.Fprintf(out, "Worker        %s\n", info.Worker)
	_, _ = fmt.Fprintf(out, "Harness       %s\n", run.Harness)
	_, _ = fmt.Fprintf(out, "Runner        %s\n", runnerLabel)
	if strings.TrimSpace(run.ParentRunID) != "" {
		_, _ = fmt.Fprintf(out, "Parent        %s\n", run.ParentRunID)
	}
	_, _ = fmt.Fprintf(out, "Exit          %s\n", exitLabel)
	_, _ = fmt.Fprintf(out, "Latest seq    %d\n", info.LatestSeq)
	_, _ = fmt.Fprintf(out, "Changes       %s\n", changesLabel)
	_, _ = fmt.Fprintf(out, "Verification  %s\n", info.VerificationStatus)
	if run.Usage != nil && !run.Usage.IsEmpty() {
		_, _ = fmt.Fprintf(out, "Usage         %d req · %d in / %d out tok · $%.4f (observed proxy usage)\n",
			run.Usage.Requests, run.Usage.InputTokens, run.Usage.OutputTokens, run.Usage.EstimatedUSD)
	}
	if info.ViewerURL != "" {
		_, _ = fmt.Fprintf(out, "Viewer URL    %s\n", info.ViewerURL)
	}
	if len(pendingGates) > 0 {
		_, _ = fmt.Fprintln(out, "\nDecision required")
		for _, g := range pendingGates {
			action := strings.TrimSpace(g.Metadata["action"])
			heading := "Resolve governance gate"
			switch action {
			case "spawn":
				heading = "Approve child execution"
			case "publish":
				heading = "Approve publication intent"
			}
			authority := "local state dir"
			if strings.TrimSpace(opts.serverURL) != "" {
				authority = "control server · operator"
			} else if action == "spawn" {
				authority = "control server · operator (approve via --server so the live queue dispatches immediately)"
			}
			_, _ = fmt.Fprintf(out, "  %s    %s (%s)\n", g.ID, heading, g.Kind)
			_, _ = fmt.Fprintf(out, "  Authority   %s\n", authority)
			if strings.TrimSpace(g.Reason) != "" {
				_, _ = fmt.Fprintf(out, "  Reason      %s\n", g.Reason)
			}
			targetArgs := ""
			if displayServerURL != "" {
				targetArgs = " --server " + shellQuoteArg(displayServerURL)
				if strings.TrimSpace(opts.tokenEnv) != "" {
					targetArgs += " --token-env " + shellQuoteArg(strings.TrimSpace(opts.tokenEnv))
				}
			} else if strings.TrimSpace(opts.serverURL) == "" && strings.TrimSpace(opts.stateDir) != "" && (cmd.Flags().Changed("state-dir") || opts.stateDir != defaultStateDir()) {
				targetArgs = " --state-dir " + shellQuoteArg(opts.stateDir)
			}
			if action == "spawn" && displayServerURL == "" {
				_, _ = fmt.Fprintf(out, "  oap gate approve %s --server <url>\n", g.ID)
				_, _ = fmt.Fprintf(out, "  oap gate reject  %s --server <url>\n", g.ID)
			} else {
				_, _ = fmt.Fprintf(out, "  oap gate approve %s%s\n", g.ID, targetArgs)
				_, _ = fmt.Fprintf(out, "  oap gate reject  %s%s\n", g.ID, targetArgs)
			}
		}
	}
	return nil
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
	cmd.Flags().Int64Var(&opts.afterSeq, "after-seq", 0, "emit only events with sequence strictly greater than this cursor")
	return cmd
}

func formatTerminalEmptyLogNotice(run domain.Run, afterSeq int64) string {
	if !run.Status.IsTerminal() {
		return ""
	}
	suffix := "no transcript events emitted"
	if afterSeq > 0 {
		suffix = fmt.Sprintf("no transcript events after seq %d", afterSeq)
	}
	statusPart := fmt.Sprintf("status=%s", run.Status)
	if run.ExitCode != 0 {
		statusPart = fmt.Sprintf("status=%s exit_code=%d", run.Status, run.ExitCode)
	}
	summary := strings.TrimSpace(run.Summary)
	if summary != "" {
		return fmt.Sprintf("run %s: %s (%s) — %s\n", run.ID, statusPart, summary, suffix)
	}
	return fmt.Sprintf("run %s: %s — %s\n", run.ID, statusPart, suffix)
}

func runLogsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts logsOptions, runID string) error {
	if opts.afterSeq < 0 {
		return security.InvalidInputError("after-seq must be non-negative")
	}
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
		events, err := st.ListEvents(cmd.Context(), runID, opts.afterSeq)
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

	afterSeq := opts.afterSeq
	emittedCount := 0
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
			emittedCount++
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
				emittedCount++
			}
			if !rootOpts.jsonOutput && found && emittedCount == 0 {
				if notice := formatTerminalEmptyLogNotice(run, opts.afterSeq); notice != "" {
					_, _ = fmt.Fprint(cmd.OutOrStdout(), notice)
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
		events, perr := fetchAllRemoteEventsPaginated(cmd.Context(), opts.serverURL, token, eventsPath, opts.afterSeq, !run.Status.IsTerminal())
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
		if opts.follow && len(events) == 0 {
			if notice := formatTerminalEmptyLogNotice(run, opts.afterSeq); notice != "" {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), notice)
			}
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

	emittedCount := 0
	ndjsonEnc := json.NewEncoder(cmd.OutOrStdout())
	emit := func(ev domain.Event) error {
		emittedCount++
		if rootOpts.jsonOutput {
			return ndjsonEnc.Encode(ev)
		}
		printLogLine(cmd, ev)
		return nil
	}

	lastSeq := opts.afterSeq
	var (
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
			run = cur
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
			if followCtx.Err() != nil {
				break
			}
			var curCheck domain.Run
			if rerr := doControlRequest(followCtx, opts.serverURL, token, http.MethodGet, runPath, nil, &curCheck); rerr == nil && curCheck.Status.IsTerminal() {
				run = curCheck
				terminal = true
				streamErr = nil
			}
			break
		}
	}
	cancelStream()
	<-watchDone
	if !terminal {
		if followCtx.Err() != nil {
			return nil
		}
		if streamErr != nil {
			return streamErr
		}
		return security.UpstreamFailedError("remote log stream disconnected before run completed")
	}

	// Final paginated catch-up read so arbitrarily large transcripts (>4 MiB) never truncate.
	tail, terr := fetchAllRemoteEventsPaginated(followCtx, opts.serverURL, token, eventsPath, lastSeq, false)
	if terr != nil {
		if followCtx.Err() != nil {
			return nil
		}
		return terr
	}
	for _, ev := range tail {
		if followCtx.Err() != nil {
			return nil
		}
		if ev.Seq > lastSeq {
			if eerr := emit(ev); eerr != nil {
				return eerr
			}
			lastSeq = ev.Seq
		}
	}
	if !rootOpts.jsonOutput && emittedCount == 0 {
		if notice := formatTerminalEmptyLogNotice(run, opts.afterSeq); notice != "" {
			_, _ = fmt.Fprint(cmd.OutOrStdout(), notice)
		}
	}
	return nil
}

const remoteEventsDefaultPageSize = 256

func fetchAllRemoteEventsPaginated(ctx context.Context, serverURL, token, eventsPath string, afterSeq int64, liveSnapshot bool) ([]domain.Event, error) {
	pageSize := remoteEventsDefaultPageSize
	out := make([]domain.Event, 0)
	cursor := afterSeq
	var (
		snapshotMaxSeq    int64
		hasSnapshotMaxSeq bool
	)
	for {
		reqLimit := pageSize
		if hasSnapshotMaxSeq && snapshotMaxSeq > cursor && snapshotMaxSeq-cursor < int64(reqLimit) {
			reqLimit = int(snapshotMaxSeq - cursor)
		}
		var page []domain.Event
		reqPath := fmt.Sprintf("%s?after_seq=%d&limit=%d", eventsPath, cursor, reqLimit)
		hdrs, err := doControlRequestWithHeaders(ctx, serverURL, token, http.MethodGet, reqPath, nil, &page)
		if errors.Is(err, errControlResponseTooLarge) && reqLimit > 1 {
			pageSize = reqLimit / 2
			continue
		}
		if err != nil {
			return nil, err
		}
		if liveSnapshot && !hasSnapshotMaxSeq {
			if rawLatest := strings.TrimSpace(hdrs.Get("X-OAP-Latest-Seq")); rawLatest != "" {
				if parsed, perr := strconv.ParseInt(rawLatest, 10, 64); perr == nil && parsed >= 0 {
					snapshotMaxSeq = parsed
					hasSnapshotMaxSeq = true
				}
			}
		}
		if len(page) == 0 {
			return out, nil
		}
		advanced := false
		reachedSnapshot := false
		for _, ev := range page {
			if ev.Seq <= cursor {
				continue
			}
			if hasSnapshotMaxSeq && ev.Seq > snapshotMaxSeq {
				reachedSnapshot = true
				break
			}
			out = append(out, ev)
			cursor = ev.Seq
			advanced = true
		}
		if !advanced || reachedSnapshot || (!hasSnapshotMaxSeq && len(page) < reqLimit) || (hasSnapshotMaxSeq && cursor >= snapshotMaxSeq) {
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
