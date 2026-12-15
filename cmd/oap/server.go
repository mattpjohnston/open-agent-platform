package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

type serverOptions struct {
	listenAddr             string
	stateDir               string
	authTokenEnv           string
	oidcIssuer             string
	oidcAudience           string
	oidcJWKSURL            string
	oidcAllowedGroups      []string
	oidcAllowedSubjects    []string
	oidcAllowAny           bool
	otlpEndpoint           string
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
	cmd.Flags().StringVar(&opts.oidcIssuer, "oidc-issuer", "", "optional OpenID Connect issuer URL for bearer JWT operator auth (defaults to OAP_OIDC_ISSUER)")
	cmd.Flags().StringVar(&opts.oidcAudience, "oidc-audience", "", "required OIDC audience claim when --oidc-issuer is enabled (defaults to OAP_OIDC_AUDIENCE)")
	cmd.Flags().StringVar(&opts.oidcJWKSURL, "oidc-jwks-url", "", "optional explicit OIDC JWKS URL overriding discovery (defaults to OAP_OIDC_JWKS_URL)")
	cmd.Flags().StringSliceVar(&opts.oidcAllowedGroups, "oidc-allowed-group", nil, "allowed OIDC groups claim value (repeatable)")
	cmd.Flags().StringSliceVar(&opts.oidcAllowedSubjects, "oidc-allowed-subject", nil, "allowed OIDC subject claim value (repeatable)")
	cmd.Flags().BoolVar(&opts.oidcAllowAny, "oidc-allow-any-authenticated", false, "allow any verified token matching issuer and audience without group/subject restrictions")
	cmd.Flags().StringVar(&opts.otlpEndpoint, "otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace endpoint (defaults to OAP_OTLP_ENDPOINT)")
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
	oidcIssuer := strings.TrimSpace(opts.oidcIssuer)
	if oidcIssuer == "" {
		oidcIssuer = strings.TrimSpace(os.Getenv("OAP_OIDC_ISSUER"))
	}
	oidcAudience := strings.TrimSpace(opts.oidcAudience)
	if oidcAudience == "" {
		oidcAudience = strings.TrimSpace(os.Getenv("OAP_OIDC_AUDIENCE"))
	}
	oidcJWKSURL := strings.TrimSpace(opts.oidcJWKSURL)
	if oidcJWKSURL == "" {
		oidcJWKSURL = strings.TrimSpace(os.Getenv("OAP_OIDC_JWKS_URL"))
	}

	if !isLoopbackListenSpec(opts.listenAddr) && strings.TrimSpace(authToken) == "" && oidcIssuer == "" {
		return security.AuthDeniedError("non-loopback server listen requires --auth-token-env or --oidc-issuer")
	}

	var oidcVerifier control.TokenVerifier
	if oidcIssuer != "" {
		v, verr := auth.NewOIDCVerifier(auth.OIDCConfig{
			IssuerURL:             oidcIssuer,
			Audience:              oidcAudience,
			JWKSURL:               oidcJWKSURL,
			AllowedGroups:         opts.oidcAllowedGroups,
			AllowedSubjects:       opts.oidcAllowedSubjects,
			AllowAnyAuthenticated: opts.oidcAllowAny,
		})
		if verr != nil {
			return verr
		}
		oidcVerifier = v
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
	otlpEndpoint := strings.TrimSpace(opts.otlpEndpoint)
	if otlpEndpoint == "" {
		otlpEndpoint = strings.TrimSpace(os.Getenv("OAP_OTLP_ENDPOINT"))
	}
	var otlpExp *telemetry.OTLPExporter
	if otlpEndpoint != "" {
		otlpExp, err = telemetry.NewOTLPExporter(telemetry.OTLPConfig{
			Endpoint:    otlpEndpoint,
			ServiceName: "oap-server",
			Backstop:    backstop,
		})
		if err != nil {
			return err
		}
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = otlpExp.Shutdown(shutCtx)
			if dropped := otlpExp.DropCount(); dropped > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[telemetry] dropped %d OTLP spans\n", dropped)
			}
		}()
	}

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
		OIDCVerifier:           oidcVerifier,
		WorkerAuthToken:        workerAuthToken,
		WorkerTokens:           workerTokens,
		WorkerLabels:           workerLabels,
		GitHubWebhookSecret:    ghSecret,
		GenericWebhookSecret:   genSecret,
		SpawnPolicy:            &spawnPol,
		Backstop:               backstop,
		AuditLog:               auditLog,
		Telemetry:              otlpExp,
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
