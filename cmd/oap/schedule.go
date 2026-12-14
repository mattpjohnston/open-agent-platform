package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func newScheduleCmd(rootOpts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "schedule",
		Short: "Manage and trigger recurring chore schedules",
	}
	cmd.AddCommand(
		newScheduleAddCmd(rootOpts),
		newScheduleListCmd(rootOpts),
		newScheduleRemoveCmd(rootOpts),
		newScheduleRunDueCmd(rootOpts),
	)
	return cmd
}

func newScheduleAddCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		id        string
		cronExpr  string
		repos     []string
		harness   string
		labels    []string
		disabled  bool
		stateDir  string
		serverURL string
		tokenEnv  string
	)
	cmd := &cobra.Command{
		Use:   "add [flags] -- <command...>",
		Short: "Create or update a recurring chore schedule",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			labelMap, err := parseKeyValuePairs(labels)
			if err != nil {
				return err
			}
			sched := domain.Schedule{
				ID:        id,
				Cron:      cronExpr,
				Repos:     repos,
				Mode:      domain.RunModeChore,
				Harness:   harness,
				Command:   args,
				Labels:    labelMap,
				Enabled:   !disabled,
				CreatedAt: time.Now().UTC(),
			}
			if err := sched.Validate(); err != nil {
				return security.InvalidInputError("invalid schedule definition")
			}

			if serverURL != "" {
				token, terr := readOptionalEnvToken(tokenEnv)
				if terr != nil {
					return terr
				}
				var out domain.Schedule
				if err := doControlRequest(cmd.Context(), serverURL, token, http.MethodPost, "/api/v1/schedules", sched, &out); err != nil {
					return err
				}
				sched = out
			} else {
				st, err := store.OpenSQLite(stateDir, nil)
				if err != nil {
					return err
				}
				defer func() { _ = st.Close() }()
				if err := st.UpsertSchedule(cmd.Context(), sched); err != nil {
					return err
				}
			}

			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), sched)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "schedule %s saved (%s -> %v)\n", sched.ID, sched.Cron, sched.Repos)
			return nil
		},
	}

	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&id, "id", "", "unique schedule identifier")
	cmd.Flags().StringVar(&cronExpr, "cron", "", "5-field UTC cron expression")
	cmd.Flags().StringSliceVar(&repos, "repo", nil, "target repository (repeatable)")
	cmd.Flags().StringVar(&harness, "harness", "exec", "harness adapter (exec|acp)")
	cmd.Flags().StringSliceVar(&labels, "label", nil, "required worker/run label in key=value format")
	cmd.Flags().BoolVar(&disabled, "disabled", false, "create schedule in disabled state")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&serverURL, "server", "", "optional control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional env var for control bearer token")
	_ = cmd.MarkFlagRequired("id")
	_ = cmd.MarkFlagRequired("cron")
	return cmd
}

func newScheduleListCmd(rootOpts *rootOptions) *cobra.Command {
	var stateDir, serverURL, tokenEnv string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List configured recurring schedules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var list []domain.Schedule
			if serverURL != "" {
				token, terr := readOptionalEnvToken(tokenEnv)
				if terr != nil {
					return terr
				}
				if err := doControlRequest(cmd.Context(), serverURL, token, http.MethodGet, "/api/v1/schedules", nil, &list); err != nil {
					return err
				}
			} else {
				st, err := store.OpenSQLite(stateDir, nil)
				if err != nil {
					return err
				}
				defer func() { _ = st.Close() }()
				list, err = st.ListSchedules(cmd.Context())
				if err != nil {
					return err
				}
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), list)
			}
			for _, s := range list {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\tcron=%q\tenabled=%v\trepos=%v\n", s.ID, s.Cron, s.Enabled, s.Repos)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&serverURL, "server", "", "optional control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional env var for control bearer token")
	return cmd
}

func newScheduleRemoveCmd(rootOpts *rootOptions) *cobra.Command {
	var stateDir, serverURL, tokenEnv string
	cmd := &cobra.Command{
		Use:   "remove <schedule-id>",
		Short: "Delete a recurring schedule by ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			schedID := args[0]
			if serverURL != "" {
				token, terr := readOptionalEnvToken(tokenEnv)
				if terr != nil {
					return terr
				}
				if err := doControlRequest(cmd.Context(), serverURL, token, http.MethodDelete, "/api/v1/schedules/"+schedID, nil, nil); err != nil {
					return err
				}
			} else {
				st, err := store.OpenSQLite(stateDir, nil)
				if err != nil {
					return err
				}
				defer func() { _ = st.Close() }()
				if err := st.DeleteSchedule(cmd.Context(), schedID); err != nil {
					return err
				}
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]string{"deleted": schedID})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted schedule %s\n", schedID)
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&serverURL, "server", "", "optional control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional env var for control bearer token")
	return cmd
}

func newScheduleRunDueCmd(rootOpts *rootOptions) *cobra.Command {
	var stateDir, atRaw, serverURL, tokenEnv string
	cmd := &cobra.Command{
		Use:   "run-due",
		Short: "Evaluate and enqueue all due schedules for the current minute",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			at := time.Now().UTC()
			if atRaw != "" {
				parsed, err := time.Parse(time.RFC3339, atRaw)
				if err != nil {
					return security.InvalidInputError("invalid --at timestamp (expected RFC3339)")
				}
				at = parsed.UTC()
			}
			var runs []domain.Run
			if serverURL != "" {
				token, terr := readOptionalEnvToken(tokenEnv)
				if terr != nil {
					return terr
				}
				if err := doControlRequest(cmd.Context(), serverURL, token, http.MethodPost, "/api/v1/schedules/run-due", map[string]string{"at": at.Format(time.RFC3339)}, &runs); err != nil {
					return err
				}
			} else {
				st, err := store.OpenSQLite(stateDir, nil)
				if err != nil {
					return err
				}
				defer func() { _ = st.Close() }()

				sched := control.NewCronScheduler(st, control.NewPriorityQueue(), nil, func() time.Time { return at }, nil)
				var terr error
				runs, terr = sched.Tick(context.Background(), at)
				if terr != nil {
					return terr
				}
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), runs)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "triggered %d scheduled runs\n", len(runs))
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&atRaw, "at", "", "optional RFC3339 evaluation timestamp")
	cmd.Flags().StringVar(&serverURL, "server", "", "optional control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional env var for control bearer token")
	return cmd
}
