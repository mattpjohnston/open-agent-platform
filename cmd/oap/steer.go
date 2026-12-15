package main

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func newSteerCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		serverURL string
		tokenEnv  string
		runID     string
		author    string
		message   string
	)
	cmd := &cobra.Command{
		Use:   "steer [flags] [message]",
		Short: "Send mid-run checkpoint guidance to an active control-plane run",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			content := strings.TrimSpace(message)
			if content == "" && len(args) > 0 {
				content = strings.TrimSpace(args[0])
			}
			if content == "" {
				return security.InvalidInputError("steer message must not be empty")
			}
			token, err := readOptionalEnvToken(tokenEnv)
			if err != nil {
				return err
			}
			var out domain.SteerMessage
			err = doControlRequest(cmd.Context(), serverURL, token, http.MethodPost, "/api/v1/runs/"+runID+"/steer", map[string]string{
				"author":  author,
				"content": content,
			}, &out)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "steered run %s (seq=%d)\n", out.RunID, out.Seq)
			return nil
		},
	}

	cmd.Flags().StringVar(&serverURL, "server", "http://127.0.0.1:8080", "control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&runID, "run", "", "target run identifier")
	cmd.Flags().StringVar(&author, "author", "operator", "author identity recorded with steer message")
	cmd.Flags().StringVar(&message, "message", "", "checkpoint guidance text")
	_ = cmd.MarkFlagRequired("run")
	return cmd
}
