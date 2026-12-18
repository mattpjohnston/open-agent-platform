package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func newDBCmd(rootOpts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "db",
		Short: "Inspect, back up, and safely prune SQLite WAL state",
	}
	cmd.AddCommand(
		newDBStatusCmd(rootOpts),
		newDBBackupCmd(rootOpts),
		newDBPruneCmd(rootOpts),
	)
	return cmd
}

func newDBStatusCmd(rootOpts *rootOptions) *cobra.Command {
	var stateDir string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show SQLite schema version, integrity check, file sizes, and row counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			backstop := security.NewSecretBackstop()
			st, err := store.OpenSQLiteReadOnly(stateDir, backstop)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			rep, err := st.DBStatus(cmd.Context())
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintf(tw, "DATABASE\t%s\n", rep.DBPath)
			_, _ = fmt.Fprintf(tw, "SCHEMA\tv%d/v%d (compatible=%v, journal=%s, integrity_ok=%v)\n",
				rep.SchemaVersion, rep.ExpectedSchemaVersion, rep.SchemaCompatible, rep.JournalMode, rep.IntegrityOK)
			if !rep.SchemaCompatible && rep.SchemaDetail != "" {
				_, _ = fmt.Fprintf(tw, "SCHEMA_DETAIL\t%s\n", rep.SchemaDetail)
			}
			if len(rep.MissingTables) > 0 {
				_, _ = fmt.Fprintf(tw, "MISSING_TABLES\t%s\n", strings.Join(rep.MissingTables, ","))
			}
			if len(rep.MissingColumns) > 0 {
				_, _ = fmt.Fprintf(tw, "MISSING_COLUMNS\t%s\n", strings.Join(rep.MissingColumns, ","))
			}
			_, _ = fmt.Fprintf(tw, "SIZE\tdb=%dB wal=%dB\n", rep.DBBytes, rep.WALBytes)
			_, _ = fmt.Fprintf(tw, "ACTIVE\tleased_jobs=%d queued_jobs=%d pending_gates=%d in_flight_publications=%d\n",
				rep.ActiveLeasedJobs, rep.PendingQueuedJobs, rep.PendingGates, rep.InFlightPubs)
			tables := make([]string, 0, len(rep.TableCounts))
			for k := range rep.TableCounts {
				tables = append(tables, k)
			}
			sort.Strings(tables)
			for _, t := range tables {
				_, _ = fmt.Fprintf(tw, "TABLE %s\t%d\n", t, rep.TableCounts[t])
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	return cmd
}

func newDBBackupCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir   string
		targetPath string
	)
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Create an online WAL-safe 0600 SQLite backup snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			backstop := security.NewSecretBackstop()
			st, err := store.OpenSQLiteReadOnly(stateDir, backstop)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			rep, err := st.BackupTo(cmd.Context(), targetPath)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "backed up %s -> %s (%d bytes, sha256=%s)\n",
				rep.SourcePath, rep.BackupPath, rep.SizeBytes, rep.SHA256)
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&targetPath, "to", "", "destination file path for the 0600 backup snapshot (must not exist)")
	_ = cmd.MarkFlagRequired("to")
	return cmd
}

func newDBPruneCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir  string
		olderThan string
		dryRun    bool
	)
	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Safely prune old terminal transcripts, diffs, and benchmark variant blobs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dur, err := parseRetentionDuration(olderThan)
			if err != nil {
				return err
			}
			backstop := security.NewSecretBackstop()
			var st *store.SQLiteStore
			if dryRun {
				st, err = store.OpenSQLiteReadOnly(stateDir, backstop)
			} else {
				st, err = store.OpenSQLiteExisting(stateDir, backstop)
			}
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			rep, err := st.Prune(cmd.Context(), store.PruneOptions{
				OlderThan: dur,
				DryRun:    dryRun,
			})
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			modeLabel := "pruned"
			if rep.DryRun {
				modeLabel = "dry-run"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap db prune (%s, cutoff=%s): eligible_runs=%d protected_runs=%d events=%d diffs=%d steer=%d bench_diffs=%d files=%d wal_checkpoint=%v\n",
				modeLabel, rep.Cutoff.Format(time.RFC3339), rep.EligibleRuns, rep.ProtectedRuns,
				rep.PrunedEvents, rep.PrunedDiffs, rep.PrunedSteerMessages, rep.PrunedBenchVariantDiffs,
				rep.PrunedArtifactFiles, rep.CheckpointedWAL)
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&olderThan, "older-than", "30d", "retention threshold (e.g. 30d, 720h, 15m)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "report what would be pruned without modifying SQLite or disk artifacts")
	return cmd
}

func parseRetentionDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, security.InvalidInputError("retention duration must not be empty")
	}
	if strings.HasSuffix(s, "d") {
		numStr := strings.TrimSuffix(s, "d")
		days, err := strconv.Atoi(numStr)
		if err != nil || days <= 0 || days > 36500 {
			return 0, security.InvalidInputError("invalid day retention duration")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	dur, err := time.ParseDuration(s)
	if err != nil || dur <= 0 {
		return 0, security.InvalidInputError("invalid retention duration")
	}
	return dur, nil
}
