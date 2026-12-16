package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type gateListOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
	runID     string
	kind      string
	decision  string
	assignee  string
	limit     int
}

type gateResolveOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
	actor     string
	note      string
}

type gateStatsOptions struct {
	stateDir  string
	serverURL string
	tokenEnv  string
	runID     string
}

func newGateCmd(rootOpts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gate",
		Short: "Inspect and resolve human-attention governance gates",
	}
	cmd.AddCommand(
		newGateListCmd(rootOpts),
		newGateApproveCmd(rootOpts),
		newGateRejectCmd(rootOpts),
		newGateStatsCmd(rootOpts),
	)
	return cmd
}

func newGateListCmd(rootOpts *rootOptions) *cobra.Command {
	var opts gateListOptions
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List recorded governance gates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runGateListCmd(cmd, rootOpts, opts)
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&opts.runID, "run", "", "filter gates by run ID")
	cmd.Flags().StringVar(&opts.kind, "kind", "", "filter gates by kind (taste|accountability|meat_proxy)")
	cmd.Flags().StringVar(&opts.decision, "decision", "", "filter gates by decision (pending|approved|rejected)")
	cmd.Flags().StringVar(&opts.assignee, "assignee", "", "filter gates by assignee")
	cmd.Flags().IntVar(&opts.limit, "limit", 50, "maximum number of gates to return")
	return cmd
}

func newGateApproveCmd(rootOpts *rootOptions) *cobra.Command {
	return newGateResolveCmd(rootOpts, "approve", "Approve a pending governance gate", true)
}

func newGateRejectCmd(rootOpts *rootOptions) *cobra.Command {
	return newGateResolveCmd(rootOpts, "reject", "Reject a pending governance gate", false)
}

func newGateResolveCmd(rootOpts *rootOptions, use, short string, approve bool) *cobra.Command {
	var opts gateResolveOptions
	cmd := &cobra.Command{
		Use:   use + " <gate-id>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGateResolveCmd(cmd, rootOpts, opts, args[0], approve)
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&opts.actor, "by", "operator", "human reviewer identifier recording resolution")
	cmd.Flags().StringVar(&opts.note, "note", "", "optional resolution rationale note")
	return cmd
}

func newGateStatsCmd(rootOpts *rootOptions) *cobra.Command {
	var opts gateStatsOptions
	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Show gate counts including meat_proxy infrastructure gap ratio",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runGateStatsCmd(cmd, rootOpts, opts)
		},
	}
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&opts.runID, "run", "", "optional run ID scope")
	return cmd
}

func runGateListCmd(cmd *cobra.Command, rootOpts *rootOptions, opts gateListOptions) error {
	var (
		gates []domain.Gate
		err   error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		q := url.Values{}
		if v := strings.TrimSpace(opts.runID); v != "" {
			q.Set("run_id", v)
		}
		if v := strings.TrimSpace(opts.kind); v != "" {
			q.Set("kind", v)
		}
		if v := strings.TrimSpace(opts.decision); v != "" {
			q.Set("decision", v)
		}
		if v := strings.TrimSpace(opts.assignee); v != "" {
			q.Set("assignee", v)
		}
		apiPath := "/api/v1/gates"
		if enc := q.Encode(); enc != "" {
			apiPath += "?" + enc
		}
		err = doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, apiPath, nil, &gates)
		if err == nil && opts.limit > 0 && len(gates) > opts.limit {
			gates = gates[:opts.limit]
		}
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()

		q := gate.NewQueue(st, nil, nil)
		gates, err = q.List(cmd.Context(), store.GateFilter{
			RunID:    strings.TrimSpace(opts.runID),
			Kind:     domain.GateKind(strings.TrimSpace(opts.kind)),
			Decision: domain.GateDecision(strings.TrimSpace(opts.decision)),
			Assignee: strings.TrimSpace(opts.assignee),
			Limit:    opts.limit,
		})
	}
	if err != nil {
		return err
	}
	if gates == nil {
		gates = []domain.Gate{}
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), gates)
	}

	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "GATE_ID\tRUN_ID\tACTION\tKIND\tDECISION\tASSIGNEE\tINTENT\tCREATED\tREASON")
	for _, g := range gates {
		action := strings.TrimSpace(g.Metadata["action"])
		if action == "" {
			action = "-"
		}
		intentSummary := formatGateIntentSummary(g.Metadata)
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			g.ID, g.RunID, action, g.Kind, g.Decision, g.Assignee, intentSummary, g.CreatedAt.UTC().Format(time.RFC3339), g.Reason)
	}
	return tw.Flush()
}

func formatGateIntentSummary(meta map[string]string) string {
	if len(meta) == 0 {
		return "-"
	}
	digest := strings.TrimSpace(meta["intent_digest"])
	if digest == "" {
		if child := strings.TrimSpace(meta["child_run_id"]); child != "" {
			return "child=" + child
		}
		if benchID := strings.TrimSpace(meta["bench_id"]); benchID != "" {
			return "bench=" + benchID
		}
		return "-"
	}
	shortDigest := digest
	if len(shortDigest) > 12 {
		shortDigest = shortDigest[:12]
	}
	parts := []string{"sha256:" + shortDigest}
	if head := strings.TrimSpace(meta["head_branch"]); head != "" {
		base := strings.TrimSpace(meta["base_branch"])
		if base != "" {
			parts = append(parts, head+"->"+base)
		} else {
			parts = append(parts, head)
		}
	}
	if baseSHA := strings.TrimSpace(meta["base_commit"]); baseSHA != "" {
		if len(baseSHA) > 8 {
			baseSHA = baseSHA[:8]
		}
		parts = append(parts, "base="+baseSHA)
	}
	return strings.Join(parts, " ")
}

func runGateResolveCmd(cmd *cobra.Command, rootOpts *rootOptions, opts gateResolveOptions, gateID string, approve bool) error {
	var (
		updated domain.Gate
		err     error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		action := "approve"
		if !approve {
			action = "reject"
		}
		err = doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodPost,
			"/api/v1/gates/"+url.PathEscape(gateID)+"/"+action,
			map[string]string{"actor": opts.actor, "note": opts.note},
			&updated,
		)
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()

		q := gate.NewQueue(st, nil, nil)
		if approve {
			updated, err = q.Approve(cmd.Context(), gateID, opts.actor, opts.note)
		} else {
			updated, err = q.Reject(cmd.Context(), gateID, opts.actor, opts.note)
		}
	}
	if err != nil {
		return err
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), updated)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap gate %s: decision=%s by=%s\n", updated.ID, updated.Decision, updated.ResolvedBy)
	return nil
}

func runGateStatsCmd(cmd *cobra.Command, rootOpts *rootOptions, opts gateStatsOptions) error {
	var (
		stats domain.GateStats
		err   error
	)
	if strings.TrimSpace(opts.serverURL) != "" {
		token, terr := readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		apiPath := "/api/v1/gates/stats"
		if v := strings.TrimSpace(opts.runID); v != "" {
			apiPath += "?run_id=" + url.QueryEscape(v)
		}
		err = doControlRequest(cmd.Context(), opts.serverURL, token, http.MethodGet, apiPath, nil, &stats)
	} else {
		st, serr := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()

		q := gate.NewQueue(st, nil, nil)
		stats, err = q.Stats(cmd.Context(), strings.TrimSpace(opts.runID))
	}
	if err != nil {
		return err
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), stats)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(),
		"total=%d pending=%d approved=%d rejected=%d taste=%d accountability=%d meat_proxy=%d (%.1f%%)\n",
		stats.Total, stats.Pending, stats.Approved, stats.Rejected,
		stats.ByKind[domain.GateKindTaste], stats.ByKind[domain.GateKindAccountability],
		stats.MeatProxyCount, stats.MeatProxyRatio*100.0,
	)
	return nil
}
