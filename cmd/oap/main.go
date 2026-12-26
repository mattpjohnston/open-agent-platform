package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func defaultProxySocketPath() string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(runtimeDir, "oap-proxy.sock")
	}
	return filepath.Join(os.TempDir(), "oap-proxy.sock")
}

func defaultStateDir() string {
	if stateDir := os.Getenv("OAP_STATE_DIR"); stateDir != "" {
		return stateDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".oap")
	}
	return filepath.Join(os.TempDir(), "oap-state")
}

type rootOptions struct {
	jsonOutput bool
}

type exitCoder interface {
	ExitCode() int
}

type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return ""
}

func (e exitError) Unwrap() error {
	return e.err
}

func (e exitError) ExitCode() int {
	return e.code
}

func newRootCmd(out, errOut io.Writer) *cobra.Command {
	opts := &rootOptions{}
	cmd := &cobra.Command{
		Use:           "oap",
		Short:         "Open Agent Platform CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.SetOut(out)
	cmd.SetErr(errOut)
	cmd.PersistentFlags().BoolVar(&opts.jsonOutput, "json", false, "emit machine-readable JSON output")

	cmd.AddCommand(
		newVersionCmd(opts),
		newProxyCmd(opts),
		newShimCmd(opts),
		newRunCmd(opts),
		newCraftCmd(opts),
		newRunsCmd(opts),
		newShowCmd(opts),
		newLogsCmd(opts),
		newDiffCmd(opts),
		newGateCmd(opts),
		newPublishCmd(opts),
		newServerCmd(opts),
		newPairCmd(opts),
		newWorkerCmd(opts),
		newWorkersCmd(opts),
		newCancelCmd(opts),
		newScheduleCmd(opts),
		newSpawnCmd(opts),
		newSteerCmd(opts),
		newBenchCmd(opts),
		newRoutingCmd(opts),
		newToolsCmd(opts),
		newSyncCmd(opts),
		newUsageCmd(opts),
		newDoctorCmd(opts),
		newDBCmd(opts),
	)
	applyValueFreeFlagErrors(cmd)
	return cmd
}

func applyValueFreeFlagErrors(cmd *cobra.Command) {
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error {
		return security.InvalidInputError("invalid command flag or value")
	})
	for _, sub := range cmd.Commands() {
		applyValueFreeFlagErrors(sub)
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func run(args []string, out, errOut io.Writer) int {
	cmd := newRootCmd(out, errOut)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		var ec exitCoder
		if errors.As(err, &ec) {
			if msg := err.Error(); msg != "" && ec.ExitCode() != 0 {
				_, _ = fmt.Fprintln(errOut, msg)
			}
			return ec.ExitCode()
		}
		_, _ = fmt.Fprintln(errOut, err.Error())
		return 1
	}
	return 0
}

func main() {
	args := os.Args[1:]
	if len(os.Args) > 0 {
		switch filepath.Base(os.Args[0]) {
		case "oap-mcp":
			args = append([]string{"shim", "mcp"}, args...)
		case "oap-lsp":
			args = append([]string{"shim", "lsp"}, args...)
		}
	}
	os.Exit(run(args, os.Stdout, os.Stderr))
}
