package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type serverOptions struct {
	listenAddr             string
	stateDir               string
	authTokenEnv           string
	workerAuthTokenEnv     string
	workerTokenEnvs        []string
	workerLabels           []string
	githubSecretEnv        string
	genericSecretEnv       string
	maxSpawnDepth          int
	maxSpawnChildren       int
	spawnRequireApproval   bool
	tickInterval           time.Duration
	workerHeartbeatTimeout time.Duration
	auditLogPath           string
}

func newServerCmd(rootOpts *rootOptions) *cobra.Command {
	var opts serverOptions
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Start the self-hosted oap control plane server and UI",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServerCmd(cmd, rootOpts, opts)
		},
	}

	cmd.Flags().StringVar(&opts.listenAddr, "listen", "127.0.0.1:8080", "HTTP listen address")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and artifact directory")
	cmd.Flags().StringVar(&opts.authTokenEnv, "auth-token-env", "", "host env var holding operator control API bearer token")
	cmd.Flags().StringVar(&opts.workerAuthTokenEnv, "worker-auth-token-env", "", "optional shared worker WebSocket bearer token env var")
	cmd.Flags().StringSliceVar(&opts.workerTokenEnvs, "worker-token-env", nil, "per-worker WebSocket token mapping in workerID=ENV_VAR format")
	cmd.Flags().StringArrayVar(&opts.workerLabels, "worker-label", nil, "trusted server-enforced worker capability label in workerID=key=value format")
	cmd.Flags().StringVar(&opts.githubSecretEnv, "github-webhook-secret-env", "", "optional host env var holding GitHub webhook HMAC secret")
	cmd.Flags().StringVar(&opts.genericSecretEnv, "generic-webhook-secret-env", "", "optional host env var holding generic webhook HMAC secret")
	cmd.Flags().IntVar(&opts.maxSpawnDepth, "max-spawn-depth", 2, "maximum parent/child spawn nesting depth")
	cmd.Flags().IntVar(&opts.maxSpawnChildren, "max-spawn-children", 4, "maximum child runs per parent run")
	cmd.Flags().BoolVar(&opts.spawnRequireApproval, "spawn-require-approval", true, "require human Gate approval before running spawned child runs")
	cmd.Flags().DurationVar(&opts.tickInterval, "tick-interval", 30*time.Second, "cron scheduler evaluation interval")
	cmd.Flags().DurationVar(&opts.workerHeartbeatTimeout, "worker-heartbeat-timeout", 35*time.Second, "worker liveness timeout before evicting stalled workers (>=30s)")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")

	return cmd
}

func isLoopbackListenSpec(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runServerCmd(cmd *cobra.Command, rootOpts *rootOptions, opts serverOptions) error {
	authToken, err := readOptionalEnvToken(opts.authTokenEnv)
	if err != nil {
		return err
	}
	if !isLoopbackListenSpec(opts.listenAddr) && strings.TrimSpace(authToken) == "" {
		return security.AuthDeniedError("non-loopback server listen requires --auth-token-env")
	}
	if opts.workerHeartbeatTimeout < 30*time.Second {
		return security.InvalidInputError("server --worker-heartbeat-timeout must be at least 30s")
	}

	workerAuthToken, err := readOptionalEnvToken(opts.workerAuthTokenEnv)
	if err != nil {
		return err
	}
	workerEnvPairs, err := parseKeyValuePairs(opts.workerTokenEnvs)
	if err != nil {
		return err
	}
	var workerTokens map[string]string
	if len(workerEnvPairs) > 0 {
		workerTokens = make(map[string]string, len(workerEnvPairs))
		for workerID, envName := range workerEnvPairs {
			tok, terr := readOptionalEnvToken(envName)
			if terr != nil || strings.TrimSpace(tok) == "" {
				return security.AuthDeniedError("worker token env var is unset")
			}
			workerTokens[workerID] = tok
		}
	}
	if !isLoopbackListenSpec(opts.listenAddr) && strings.TrimSpace(workerAuthToken) == "" && len(workerTokens) == 0 {
		return security.AuthDeniedError("non-loopback server listen requires --worker-auth-token-env or --worker-token-env")
	}

	workerLabels, err := parseWorkerLabels(opts.workerLabels)
	if err != nil {
		return err
	}

	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(opts.stateDir, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	ghSecret, err := readOptionalEnvToken(opts.githubSecretEnv)
	if err != nil {
		return err
	}
	genSecret, err := readOptionalEnvToken(opts.genericSecretEnv)
	if err != nil {
		return err
	}

	var auditLog *security.AuditLog
	if opts.auditLogPath != "" {
		auditLog, err = security.OpenAuditLog(opts.auditLogPath, backstop)
		if err != nil {
			return err
		}
	}

	spawnPol := domain.SpawnPolicy{
		MaxDepth:        opts.maxSpawnDepth,
		MaxChildren:     opts.maxSpawnChildren,
		RequireApproval: opts.spawnRequireApproval,
	}
	srv, err := control.NewServer(control.ServerConfig{
		Store:                  st,
		AuthToken:              authToken,
		WorkerAuthToken:        workerAuthToken,
		WorkerTokens:           workerTokens,
		WorkerLabels:           workerLabels,
		GitHubWebhookSecret:    ghSecret,
		GenericWebhookSecret:   genSecret,
		SpawnPolicy:            &spawnPol,
		Backstop:               backstop,
		AuditLog:               auditLog,
		WorkerHeartbeatTimeout: opts.workerHeartbeatTimeout,
	})
	if err != nil {
		return err
	}

	ln, err := (&net.ListenConfig{}).Listen(cmd.Context(), "tcp", opts.listenAddr)
	if err != nil {
		return security.InvalidInputError("cannot bind control server address")
	}

	if rootOpts.jsonOutput {
		_ = writeJSON(cmd.OutOrStdout(), map[string]any{
			"listen":    ln.Addr().String(),
			"state_dir": opts.stateDir,
			"ui":        true,
		})
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap server listening on http://%s\n", ln.Addr().String())
	}

	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Start(sigCtx, ln, opts.tickInterval)
}
