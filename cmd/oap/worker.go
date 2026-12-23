package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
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
	providerKinds     map[string]string
	configPath        string
	placeholderToken  string
	heartbeatInterval time.Duration
	drainTimeout      time.Duration
	exitOnDrain       bool
	choreTimeout      time.Duration
	choreMaxRequests  int
	choreMaxSpendUSD  float64
	resourceCeilings  resourceCeilingFlags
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
	cmd.Flags().StringToStringVar(&opts.providerKinds, "provider-kinds", nil, "optional credential-free provider parser mapping (name=anthropic|gemini|openai) when forwarding via --proxy-sock")
	cmd.Flags().StringVar(&opts.configPath, "config", "", "optional YAML provider & MCP config file (oap.yaml)")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "container placeholder token")
	cmd.Flags().DurationVar(&opts.heartbeatInterval, "heartbeat-interval", 10*time.Second, "worker heartbeat interval (max 10s)")
	cmd.Flags().DurationVar(&opts.drainTimeout, "drain-timeout", 30*time.Second, "bounded graceful drain window on SIGTERM/SIGINT before cancelling remaining leases")
	cmd.Flags().BoolVar(&opts.exitOnDrain, "exit-on-drain", false, "exit cleanly once active leases finish after server-initiated drain")
	cmd.Flags().DurationVar(&opts.choreTimeout, "chore-timeout", 0, "optional chore-mode wall duration limit (0 = default 10m; Craft Mode remains unlimited)")
	cmd.Flags().IntVar(&opts.choreMaxRequests, "chore-max-requests", 0, "optional chore-mode request count limit (0 = default 200; Craft Mode remains unlimited)")
	cmd.Flags().Float64Var(&opts.choreMaxSpendUSD, "chore-max-spend-usd", 0, "optional chore-mode estimated USD spend cap (0 = unset; Craft Mode remains unlimited)")
	bindResourceCeilingFlags(cmd, &opts.resourceCeilings)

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
	hostCeilings, err := resolveResourceCeilings(cmd, opts.resourceCeilings)
	if err != nil {
		return err
	}
	if _, err := domain.ChorePolicy(opts.choreTimeout, opts.choreMaxRequests, opts.choreMaxSpendUSD); err != nil {
		return security.InvalidInputError("invalid worker chore limits")
	}
	if opts.drainTimeout < 0 {
		return security.InvalidInputError("worker --drain-timeout must be non-negative")
	}

	var (
		runner  sandbox.Runner
		shimBin string
	)
	switch strings.TrimSpace(opts.runnerName) {
	case "docker", "":
		runner = &sandbox.DockerRunner{
			DefaultImage:        "alpine:latest",
			ResourceCeilings:    hostCeilings,
			IsolateProcessGroup: true,
		}
		shimBin, err = proxy.ResolveCurrentContainerShimPath()
		if err != nil {
			return err
		}
		if _, serr := os.Stat(shimBin); serr != nil {
			return security.InvalidInputError("container shim binary not found on host")
		}
	case "direct":
		runner = &sandbox.DirectRunner{DisableSignalForwarding: true}
	default:
		return security.InvalidInputError("worker --runner must be docker or direct")
	}

	backstop := security.NewSecretBackstop()
	upstreamSock := strings.TrimSpace(opts.proxySock)
	cfgPath := strings.TrimSpace(opts.configPath)
	var forwardPricingEstimator *proxy.PricingEstimator
	if upstreamSock != "" && cfgPath != "" {
		forwardPricingEstimator, err = loadForwardingPricingEstimator(cfgPath)
		if err != nil {
			return err
		}
	} else if cfgPath != "" {
		if _, err := proxy.LoadConfig(cfgPath); err != nil {
			return err
		}
	}
	if upstreamSock != "" {
		if err := validateReachableUnixSocket(cmd.Context(), upstreamSock); err != nil {
			return err
		}
	}
	providerKinds, err := proxy.ValidateProviderKinds(opts.providerKinds)
	if err != nil {
		return err
	}
	useSELinux := runner.Name() == "docker" && needsSELinuxSPCProxy()
	var proxyStarter func(context.Context, control.WorkerProxySpec) (string, func(), error)
	effectiveProxySock := upstreamSock
	if useSELinux || (upstreamSock == "" && cfgPath != "") {
		effectiveProxySock = ""
		proxyStarter = func(ctx context.Context, spec control.WorkerProxySpec) (string, func(), error) {
			return startWorkerJobProxy(ctx, useSELinux, cfgPath, upstreamSock, providerKinds, spec, backstop)
		}
	}

	forceStop := make(chan struct{})
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                opts.id,
		ServerURL:         opts.serverURL,
		AuthToken:         token,
		Labels:            labelMap,
		MaxConcurrent:     opts.maxConcurrent,
		HeartbeatInterval: opts.heartbeatInterval,
		DrainTimeout:      opts.drainTimeout,
		ExitOnDrain:       opts.exitOnDrain,
		ForceStop:         forceStop,
		Backstop:          backstop,
		Executor: &control.LocalSandboxExecutor{
			WorkRoot:         opts.workRoot,
			RepoRoot:         opts.repoRoot,
			AllowAnyRepo:     opts.allowAnyRepo,
			ProxySocketPath:  effectiveProxySock,
			ProviderKinds:    providerKinds,
			ProxyStarter:     proxyStarter,
			PricingEstimator: forwardPricingEstimator,
			ShimBinaryPath:   shimBin,
			PlaceholderToken: opts.placeholderToken,
			Runner:           runner,
			Backstop:         backstop,
			ResourceCeilings: hostCeilings,
			ChoreTimeout:     opts.choreTimeout,
			ChoreMaxRequests: opts.choreMaxRequests,
			ChoreMaxSpendUSD: opts.choreMaxSpendUSD,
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

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	runCtx, runCancel := context.WithCancel(cmd.Context())
	defer runCancel()

	done := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			runCancel()
		case <-done:
			return
		}
		select {
		case <-sigCh:
			close(forceStop)
		case <-done:
		}
	}()
	defer close(done)

	return worker.Start(runCtx)
}

func validateReachableUnixSocket(ctx context.Context, sockPath string) error {
	if len(sockPath) > proxy.MaxUnixSocketPathLen {
		return security.InvalidInputError("worker proxy socket path exceeds unix socket limit")
	}
	info, err := os.Stat(sockPath)
	if err != nil {
		return security.InvalidInputError("worker proxy socket does not exist")
	}
	if info.Mode()&os.ModeSocket == 0 {
		return security.InvalidInputError("worker proxy socket path is not a unix socket")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "unix", sockPath)
	if err != nil {
		return security.UpstreamFailedError("worker proxy socket is not accepting connections")
	}
	_ = conn.Close()
	return nil
}

func startWorkerJobProxy(
	ctx context.Context,
	useSELinux bool,
	configPath string,
	upstreamSock string,
	providerKinds map[string]string,
	spec control.WorkerProxySpec,
	backstop *security.SecretBackstop,
) (string, func(), error) {
	var (
		sockDir string
		err     error
	)
	if useSELinux {
		sockDir, err = os.MkdirTemp("/tmp", "oap-wrk-*")
	} else {
		sockDir, err = os.MkdirTemp("", "oap-wrk-*")
		if err == nil && len(filepath.Join(sockDir, "proxy.sock")) > 96 {
			_ = os.RemoveAll(sockDir)
			sockDir, err = os.MkdirTemp("/tmp", "oap-wrk-*")
		}
	}
	if err != nil {
		return "", nil, security.InvalidInputError("cannot create worker proxy socket directory")
	}
	sockPath := filepath.Join(sockDir, "proxy.sock")
	if len(sockPath) > proxy.MaxUnixSocketPathLen {
		_ = os.RemoveAll(sockDir)
		return "", nil, security.InvalidInputError("worker proxy socket path exceeds unix socket limit")
	}

	if useSELinux {
		return startSELinuxProxySubprocess(ctx, selinuxProxySpec{
			configPath:          configPath,
			upstreamSock:        upstreamSock,
			providerKinds:       providerKinds,
			placeholderToken:    spec.PlaceholderToken,
			usageOutPath:        spec.UsageOutPath,
			choreMode:           spec.Mode == domain.RunModeChore,
			maxDuration:         spec.ChoreTimeout,
			maxRequests:         spec.ChoreMaxRequests,
			maxSpendUSD:         spec.ChoreMaxSpendUSD,
			canary:              spec.Canary,
			isolateProcessGroup: true,
		}, sockDir, sockPath)
	}

	var (
		reg              *proxy.Registry
		mcpProxy         *proxy.MCPProxy
		pricingEstimator *proxy.PricingEstimator
	)
	if upstreamSock == "" {
		reg, mcpProxy, _, pricingEstimator, err = buildProxyComponents(configPath, spec.PlaceholderToken, nil, backstop, spec.Canary)
		if err != nil {
			_ = os.RemoveAll(sockDir)
			return "", nil, err
		}
	} else {
		pricingEstimator, err = loadForwardingPricingEstimator(configPath)
		if err != nil {
			_ = os.RemoveAll(sockDir)
			return "", nil, err
		}
	}
	var breaker *proxy.Breaker
	if spec.Mode == domain.RunModeChore {
		breaker, err = proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{
			MaxDuration: spec.ChoreTimeout,
			MaxRequests: spec.ChoreMaxRequests,
			MaxSpendUSD: spec.ChoreMaxSpendUSD,
		})
	} else {
		breaker, err = proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{})
	}
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, err
	}
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:         sockPath,
		UpstreamSocketPath: upstreamSock,
		ProviderKinds:      providerKinds,
		Registry:           reg,
		PlaceholderToken:   spec.PlaceholderToken,
		Breaker:            breaker,
		PricingEstimator:   pricingEstimator,
		Backstop:           backstop,
		Canary:             spec.Canary,
		MCP:                mcpProxy,
	})
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, err
	}
	waitProxy, err := srv.ListenAndServeInBackground()
	if err != nil {
		_ = os.RemoveAll(sockDir)
		return "", nil, err
	}
	var stopOnce sync.Once
	cleanup := func() {
		stopOnce.Do(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
			_ = waitProxy()
			if strings.TrimSpace(spec.UsageOutPath) != "" {
				_ = proxy.WriteUsageSummaryFile(spec.UsageOutPath, srv.Usage(), backstop)
			}
			_ = os.RemoveAll(sockDir)
		})
	}
	return sockPath, cleanup, nil
}
