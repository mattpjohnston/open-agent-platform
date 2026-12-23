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
		Use:   "steer [flags] [run-id] [message]",
		Short: "Send mid-run checkpoint guidance to an active control-plane run",
		Args:  cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			runFlagSet := cmd.Flags().Changed("run")
			msgFlagSet := cmd.Flags().Changed("message")
			flagRun := strings.TrimSpace(runID)
			flagMsg := strings.TrimSpace(message)
			var targetRunID, content string
			switch {
			case runFlagSet && msgFlagSet:
				if len(args) > 0 {
					return security.InvalidInputError("unexpected positional arguments when --run and --message are set")
				}
				targetRunID = flagRun
				content = flagMsg
			case runFlagSet:
				if len(args) != 1 {
					return security.InvalidInputError("expected exactly one positional <message> when --run is set")
				}
				targetRunID = flagRun
				content = strings.TrimSpace(args[0])
			case msgFlagSet:
				if len(args) != 1 {
					return security.InvalidInputError("expected exactly one positional <run-id> when --message is set")
				}
				targetRunID = strings.TrimSpace(args[0])
				content = flagMsg
			default:
				if len(args) != 2 {
					return security.InvalidInputError("expected <run-id> and <message> (or --run and --message flags)")
				}
				targetRunID = strings.TrimSpace(args[0])
				content = strings.TrimSpace(args[1])
			}
			rid, err := domain.NewRunID(targetRunID)
			if err != nil {
				return security.InvalidInputError("valid run id is required (--run or positional <run-id>)")
			}
			if content == "" {
				return security.InvalidInputError("steer message must not be empty")
			}
			token, err := readOptionalEnvToken(tokenEnv)
			if err != nil {
				return err
			}
			var out domain.SteerMessage
			err = doControlRequest(cmd.Context(), serverURL, token, http.MethodPost, "/api/v1/runs/"+rid.String()+"/steer", map[string]string{
				"author":  author,
				"content": content,
			}, &out)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "steer accepted for run %s (seq=%d; delivery confirmed via steer.delivered event)\n", out.RunID, out.Seq)
			return nil
		},
	}

	cmd.Flags().StringVar(&serverURL, "server", "http://127.0.0.1:8080", "control plane server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringVar(&runID, "run", "", "target run identifier")
	cmd.Flags().StringVar(&author, "author", "operator", "author identity recorded with steer message")
	cmd.Flags().StringVar(&message, "message", "", "checkpoint guidance text")
	return cmd
}
