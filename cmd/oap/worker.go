package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type workerOptions struct {
	id                string
	serverURL         string
	tokenEnv          string
	labels            []string
	maxConcurrent     int
	runnerName        string
	repoRoot          string
	allowAnyRepo      bool
	workRoot          string
	proxySock         string
	placeholderToken  string
	heartbeatInterval time.Duration
}

func newWorkerCmd(rootOpts *rootOptions) *cobra.Command {
	var opts workerOptions
	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Run an outbound-only worker (zero inbound listening ports)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runWorkerCmd(cmd, rootOpts, opts)
		},
	}

	host, _ := os.Hostname()
	defaultID := "worker-local"
	if strings.TrimSpace(host) != "" {
		defaultID = "worker-" + host
	}

	cmd.Flags().StringVar(&opts.id, "id", defaultID, "unique worker identifier")
	cmd.Flags().StringVar(&opts.serverURL, "server", "http://127.0.0.1:8080", "control plane server URL")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	cmd.Flags().StringSliceVar(&opts.labels, "label", nil, "worker capability label in key=value format")
	cmd.Flags().IntVar(&opts.maxConcurrent, "max-concurrent", 1, "maximum concurrent jobs executed by this worker")
	cmd.Flags().StringVar(&opts.runnerName, "runner", "docker", "sandbox runner backend for worker jobs (docker|direct)")
	cmd.Flags().StringVar(&opts.repoRoot, "repo-root", "", "base directory for resolving relative repository slugs")
	cmd.Flags().BoolVar(&opts.allowAnyRepo, "allow-any-repo", false, "allow absolute repository paths without a configured --repo-root")
	cmd.Flags().StringVar(&opts.workRoot, "work-root", filepath.Join(defaultStateDir(), "worker-sandboxes"), "host snapshot workspace root")
	cmd.Flags().StringVar(&opts.proxySock, "proxy-sock", "", "optional host inference/MCP UDS proxy socket")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "container placeholder token")
	cmd.Flags().DurationVar(&opts.heartbeatInterval, "heartbeat-interval", 10*time.Second, "worker heartbeat interval (max 10s)")

	return cmd
}

func runWorkerCmd(cmd *cobra.Command, rootOpts *rootOptions, opts workerOptions) error {
	token, err := readOptionalEnvToken(opts.tokenEnv)
	if err != nil {
		return err
	}
	if strings.TrimSpace(opts.repoRoot) == "" && !opts.allowAnyRepo {
		return security.PathDeniedError("worker requires --repo-root unless --allow-any-repo is set")
	}
	labelMap, err := parseKeyValuePairs(opts.labels)
	if err != nil {
		return err
	}

	var (
		runner  sandbox.Runner
		shimBin string
	)
	switch strings.TrimSpace(opts.runnerName) {
	case "docker", "":
		runner = &sandbox.DockerRunner{DefaultImage: "alpine:latest"}
		shimBin, err = proxy.ResolveCurrentContainerShimPath()
		if err != nil {
			return err
		}
		if _, serr := os.Stat(shimBin); serr != nil {
			return security.InvalidInputError("container shim binary not found on host")
		}
	case "direct":
		runner = &sandbox.DirectRunner{}
	default:
		return security.InvalidInputError("worker --runner must be docker or direct")
	}

	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                opts.id,
		ServerURL:         opts.serverURL,
		AuthToken:         token,
		Labels:            labelMap,
		MaxConcurrent:     opts.maxConcurrent,
		HeartbeatInterval: opts.heartbeatInterval,
		Executor: &control.LocalSandboxExecutor{
			WorkRoot:         opts.workRoot,
			RepoRoot:         opts.repoRoot,
			AllowAnyRepo:     opts.allowAnyRepo,
			ProxySocketPath:  opts.proxySock,
			ShimBinaryPath:   shimBin,
			PlaceholderToken: opts.placeholderToken,
			Runner:           runner,
		},
	})
	if err != nil {
		return err
	}

	if rootOpts.jsonOutput {
		_ = writeJSON(cmd.OutOrStdout(), map[string]any{
			"worker_id":      opts.id,
			"server":         opts.serverURL,
			"labels":         labelMap,
			"max_concurrent": opts.maxConcurrent,
			"inbound_ports":  0,
		})
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap worker %s connecting outbound to %s (0 inbound ports)\n", opts.id, opts.serverURL)
	}

	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return worker.Start(sigCtx)
}
