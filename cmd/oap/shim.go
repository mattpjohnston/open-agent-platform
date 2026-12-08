package main

import (
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

type shimOptions struct {
	sockPath         string
	listenAddr       string
	placeholderToken string
	shutdownTimeout  time.Duration
}

type shimReadyInfo struct {
	Listen string `json:"listen"`
	Socket string `json:"socket"`
}

func newShimCmd(rootOpts *rootOptions) *cobra.Command {
	var opts shimOptions
	cmd := &cobra.Command{
		Use:   "shim [flags] -- <command...>",
		Short: "Bridge container loopback HTTP/SSE requests to the host UDS proxy",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runShimCmd(cmd, rootOpts, opts, args)
		},
	}

	defaultSock := filepath.Join(os.TempDir(), "oap-proxy.sock")
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&opts.sockPath, "sock", defaultSock, "mounted host Unix domain socket path")
	cmd.Flags().StringVar(&opts.listenAddr, "listen", "127.0.0.1:18080", "loopback listen host:port")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "placeholder token injected into child env")
	cmd.Flags().DurationVar(&opts.shutdownTimeout, "shutdown-timeout", 5*time.Second, "graceful shutdown timeout")

	return cmd
}

func runShimCmd(cmd *cobra.Command, rootOpts *rootOptions, opts shimOptions, args []string) error {
	var readyErr error
	exitCode, err := proxy.RunShim(cmd.Context(), proxy.ShimConfig{
		SocketPath:       opts.sockPath,
		ListenAddr:       opts.listenAddr,
		PlaceholderToken: opts.placeholderToken,
		Command:          args,
		Stdin:            cmd.InOrStdin(),
		Stdout:           cmd.OutOrStdout(),
		Stderr:           cmd.ErrOrStderr(),
		ShutdownTimeout:  opts.shutdownTimeout,
		OnReady: func(boundAddr string) {
			if rootOpts.jsonOutput {
				readyErr = writeJSON(cmd.ErrOrStderr(), shimReadyInfo{
					Listen: boundAddr,
					Socket: opts.sockPath,
				})
			}
		},
	})
	if readyErr != nil {
		return readyErr
	}
	if err != nil {
		return err
	}
	if exitCode != 0 {
		return exitError{code: exitCode}
	}
	return nil
}
