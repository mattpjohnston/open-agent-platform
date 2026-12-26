package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type toolsCommonOptions struct {
	toolboxDir string
	stateDir   string
	timeout    time.Duration
}

func defaultToolboxDir(stateDir string) string {
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = defaultStateDir()
	}
	return filepath.Join(base, "toolboxes")
}

func resolveToolboxDir(opts toolsCommonOptions) string {
	if d := strings.TrimSpace(opts.toolboxDir); d != "" {
		return d
	}
	return defaultToolboxDir(opts.stateDir)
}

func newToolsCmd(rootOpts *rootOptions) *cobra.Command {
	var opts toolsCommonOptions
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Manage SHA-256 hash-pinned oap.toolbox.v1 executable scripts",
	}
	cmd.PersistentFlags().StringVar(&opts.toolboxDir, "toolbox-dir", "", "allowlisted host toolbox directory (defaults to <state-dir>/toolboxes)")
	cmd.PersistentFlags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite state directory for toolbox approvals")
	cmd.PersistentFlags().DurationVar(&opts.timeout, "timeout", 15*time.Second, "per-execution toolbox timeout")

	makeCmd := &cobra.Command{
		Use:   "make <name>",
		Short: "Create a new unapproved oap.toolbox.v1 starter script",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr := &proxy.ToolboxManager{Dir: resolveToolboxDir(opts), Timeout: opts.timeout}
			scriptPath, sha, err := mgr.CreateTemplate(args[0])
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"name":     args[0],
					"path":     scriptPath,
					"sha256":   sha,
					"approved": false,
					"protocol": proxy.ToolboxProtocolV1,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created %s (sha256=%s)\nReview the script and approve before use:\n  oap tools approve %s\n", scriptPath, sha, args[0])
			return nil
		},
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List host toolbox scripts and their SHA-256 approval status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var approvalStore proxy.ToolboxApprovalStore
			if st, err := openOptionalReadOnlyStore(opts.stateDir); err == nil && st != nil {
				defer func() { _ = st.Close() }()
				approvalStore = st
			}
			mgr := &proxy.ToolboxManager{Dir: resolveToolboxDir(opts), Store: approvalStore, Timeout: opts.timeout}
			list, err := mgr.List(cmd.Context())
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"toolbox_dir": resolveToolboxDir(opts),
					"tools":       list,
				})
			}
			if len(list) == 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No toolbox scripts found in %s\n", resolveToolboxDir(opts))
				return nil
			}
			for _, item := range list {
				state := "unapproved"
				if item.Approved && item.HashMatches {
					state = "approved"
				} else if item.Approved && !item.HashMatches {
					state = "drift(re-approval-required)"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-24s %-28s sha256=%s\n", item.Name, state, item.SHA256[:12])
			}
			return nil
		},
	}

	showCmd := &cobra.Command{
		Use:   "show <name>",
		Short: "Inspect a toolbox script's SHA-256 status and oap.toolbox.v1 schema (when approved)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var approvalStore proxy.ToolboxApprovalStore
			if st, err := openOptionalReadOnlyStore(opts.stateDir); err == nil && st != nil {
				defer func() { _ = st.Close() }()
				approvalStore = st
			}
			mgr := &proxy.ToolboxManager{Dir: resolveToolboxDir(opts), Store: approvalStore, Timeout: opts.timeout}
			info, err := mgr.Show(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), info)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Tool: %s\nPath: %s\nSHA-256: %s\nApproved: %v (hash_matches=%v)\n",
				info.Name, info.Path, info.SHA256, info.Approved, info.HashMatches)
			if info.Spec != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Protocol: %s\nDescription: %s\n", info.Spec.Protocol, info.Spec.Description)
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Schema: not described (approve current SHA-256 first)")
			}
			return nil
		},
	}

	var actor string
	approveCmd := &cobra.Command{
		Use:   "approve <name>",
		Short: "Record operator SHA-256 hash-pinned approval for a toolbox script",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			mgr := &proxy.ToolboxManager{Dir: resolveToolboxDir(opts), Store: st, Timeout: opts.timeout}
			app, err := mgr.Approve(cmd.Context(), args[0], actor)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), app)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Approved toolbox %s (sha256=%s, actor=%s)\n", app.Name, app.SHA256, app.ApprovedBy)
			return nil
		},
	}
	approveCmd.Flags().StringVar(&actor, "actor", "operator", "approving operator identifier")

	var argsJSON string
	useCmd := &cobra.Command{
		Use:   "use <name>",
		Short: "Execute an approved SHA-256 hash-verified toolbox script",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := store.OpenSQLite(opts.stateDir, security.NewSecretBackstop())
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			mgr := &proxy.ToolboxManager{
				Dir:      resolveToolboxDir(opts),
				Store:    st,
				Timeout:  opts.timeout,
				Backstop: security.NewSecretBackstop(),
			}
			res, err := mgr.Execute(cmd.Context(), args[0], []byte(argsJSON))
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), res.Stdout)
			if !strings.HasSuffix(res.Stdout, "\n") {
				_, _ = fmt.Fprintln(cmd.OutOrStdout())
			}
			return nil
		},
	}
	useCmd.Flags().StringVar(&argsJSON, "args-json", "{}", "JSON object arguments passed on stdin")

	cmd.AddCommand(makeCmd, listCmd, showCmd, approveCmd, useCmd)
	return cmd
}

func openOptionalReadOnlyStore(stateDir string) (*store.SQLiteStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, nil
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, err
	}
	if _, serr := os.Stat(filepath.Join(absState, "oap.db")); serr == nil {
		return store.OpenSQLiteReadOnly(absState, security.NewSecretBackstop())
	}
	return nil, nil
}
