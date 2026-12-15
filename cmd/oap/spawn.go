package main

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func newSpawnCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		serverURL      string
		tokenEnv       string
		parentID       string
		mode           string
		repo           string
		harness        string
		assignee       string
		prompt         string
		requiredLabels []string
	)
	cmd := &cobra.Command{
		Use:   "spawn [flags] -- <command...>",
		Short: "Spawn a depth- and policy-bounded child run under a parent run",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			token, err := readOptionalEnvToken(tokenEnv)
			if err != nil {
				return err
			}
			reqLabels, err := parseKeyValuePairs(requiredLabels)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"mode":            domain.RunMode(mode),
				"repo":            repo,
				"harness":         harness,
				"command":         args,
				"prompt":          prompt,
				"assignee":        assignee,
				"required_labels": reqLabels,
			}
			var out struct {
				Run    domain.Run   `json:"run"`
				Gate   *domain.Gate `json:"gate,omitempty"`
				Paused bool         `json:"paused"`
			}
			if err := doControlRequest(cmd.Context(), serverURL, token, http.MethodPost, "/api/v1/runs/"+parentID+"/spawn", payload, &out); err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			if out.Paused && out.Gate != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "spawned child run %s paused at gate %s (pending approval)\n", out.Run.ID, out.Gate.ID)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "spawned child run %s\n", out.Run.ID)
			}
			return nil
		},
	}

	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&serverURL, "server", "http://127.0.0.1:8080", "control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&parentID, "parent", "", "parent run identifier")
	cmd.Flags().StringVar(&mode, "mode", "", "optional child mode override (craft|chore)")
	cmd.Flags().StringVar(&repo, "repo", "", "optional repository override")
	cmd.Flags().StringVar(&harness, "harness", "", "optional harness override (exec|acp)")
	cmd.Flags().StringVar(&assignee, "assignee", "", "gate assignee when approval is required")
	cmd.Flags().StringVar(&prompt, "prompt", "", "initial child task prompt")
	cmd.Flags().StringSliceVar(&requiredLabels, "required-label", nil, "required worker capability label (key=value)")
	_ = cmd.MarkFlagRequired("parent")
	return cmd
}
