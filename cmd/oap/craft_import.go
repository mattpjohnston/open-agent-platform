package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func newCraftImportCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		fromFormat string
		repoDir    string
		stateDir   string
	)
	cmd := &cobra.Command{
		Use:   "import <source-path>",
		Short: "Read-only import of a foreign Claude, Codex, Pi, or Agy session into local FTS5 memory",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(fromFormat) == "" {
				return security.InvalidInputError("craft import requires --from claude|codex|pi|agy")
			}
			backstop := security.NewSecretBackstop()
			canary, err := security.GenerateCanary()
			if err != nil {
				return err
			}
			absState, err := filepath.Abs(stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, backstop)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			out, err := craft.ImportForeignSession(cmd.Context(), st, craft.ImportRequest{
				Format:     fromFormat,
				SourcePath: args[0],
				RepoDir:    repoDir,
				Backstop:   backstop,
				Canary:     canary,
			})
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "imported %s session -> %s (entries=%d, files=%d, redacted=%d)\n",
				out.SourceFormat, out.Session.ID, out.EntriesImported, len(out.TouchedFiles), out.RedactedCount)
			return nil
		},
	}
	cmd.Flags().StringVar(&fromFormat, "from", "", "source transcript format (claude|codex|pi|agy)")
	cmd.Flags().StringVar(&repoDir, "repo", "", "optional repository root override for imported session memory scoping")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	return cmd
}
