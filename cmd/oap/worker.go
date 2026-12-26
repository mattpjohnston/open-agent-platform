package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type workerOptions struct {
	id                 string
	serverURL          string
	tokenEnv           string
	labels             []string
	maxConcurrent      int
	runnerName         string
	repoRoot           string
	discoverDirs       []string
	discoveredRepos    []string
	discoverMaxDepth   int
	discoverOnly       bool
	allowAnyRepo       bool
	workRoot           string
	proxySock          string
	providerKinds      map[string]string
	configPath         string
	placeholderToken   string
	heartbeatInterval  time.Duration
	drainTimeout       time.Duration
	exitOnDrain        bool
	choreTimeout       time.Duration
	choreMaxRequests   int
	choreMaxSpendUSD   float64
	resourceCeilings   resourceCeilingFlags
	stateDir           string
	pairSock           string
	pairPolicyPath     string
	pairRelayURL       string
	pairRelayTokenEnv  string
	pairRelayCACertDER string
	pairRelayOnly      bool
	pairDirectAddrs    []string
}

func defaultWorkerID() string {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) != "" {
		return "worker-" + strings.TrimSpace(host)
	}
	return "worker-local"
}

func bindWorkerRuntimeFlags(cmd *cobra.Command, opts *workerOptions) {
	cmd.Flags().StringVar(&opts.id, "id", defaultWorkerID(), "unique worker identifier")
	cmd.Flags().StringSliceVar(&opts.labels, "label", nil, "worker capability label in key=value format")
	cmd.Flags().IntVar(&opts.maxConcurrent, "max-concurrent", 1, "maximum concurrent jobs executed by this worker")
	cmd.Flags().StringVar(&opts.runnerName, "runner", "docker", "sandbox runner backend for worker jobs (docker|direct)")
	cmd.Flags().StringVar(&opts.repoRoot, "repo-root", "", "base directory for resolving relative repository slugs")
	cmd.Flags().StringSliceVar(&opts.discoverDirs, "discover-dirs", nil, "comma-separated or repeatable root directories to scan for local git repositories")
	cmd.Flags().IntVar(&opts.discoverMaxDepth, "discover-max-depth", defaultDiscoverMaxDepth, "maximum directory depth when scanning --discover-dirs")
	cmd.Flags().BoolVar(&opts.discoverOnly, "discover-only", false, "print discovered repositories from --discover-dirs and exit without connecting")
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
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "worker local state directory")
	cmd.Flags().StringVar(&opts.pairSock, "pair-sock", "", "optional oap-net-pair local UDS socket path")
	cmd.Flags().StringVar(&opts.pairPolicyPath, "policy-path", pairclient.DefaultPolicyPath(), "optional OS-protected device-policy.jsonc path")
	cmd.Flags().StringVar(&opts.pairRelayURL, "relay-url", "", "optional blind relay URL passed to oap-net-pair")
	cmd.Flags().StringVar(&opts.pairRelayTokenEnv, "relay-token-env", "", "optional env var holding rat_v1 relay auth token")
	cmd.Flags().StringVar(&opts.pairRelayCACertDER, "relay-ca-cert", "", "optional DER-encoded CA root cert for self-hosted/local pair-relay")
	cmd.Flags().BoolVar(&opts.pairRelayOnly, "relay-only", false, "force 100% of pairing QUIC packets through --relay-url")
	cmd.Flags().StringSliceVar(&opts.pairDirectAddrs, "direct-addr", nil, "optional direct UDP peer address hints for LAN/local testing")
	bindResourceCeilingFlags(cmd, &opts.resourceCeilings)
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

	cmd.Flags().StringVar(&opts.serverURL, "server", "http://127.0.0.1:8080", "control plane server URL (http://, https://, or pair://<host-eid>)")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	bindWorkerRuntimeFlags(cmd, &opts)

	cmd.AddCommand(
		newWorkerInviteCmd(rootOpts),
		newWorkerJoinCmd(rootOpts),
	)
	return cmd
}

func newWorkerInviteCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		name       string
		ttl        time.Duration
		window     time.Duration
		relayURL   string
		stateDir   string
		pairSock   string
		policyPath string
	)
	cmd := &cobra.Command{
		Use:   "invite",
		Short: "Create a single-use non-admin OapWorker pairing invite",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			label := strings.TrimSpace(name)
			if label == "" {
				return security.InvalidInputError("worker invite requires --name <label>")
			}
			if len(label) > 64 || strings.ContainsAny(label, "\r\n\t") {
				return security.InvalidInputError("worker invite --name must be 1..64 printable characters")
			}
			if ttl < 0 {
				return security.InvalidInputError("worker invite --ttl must be non-negative")
			}
			if window < minPairWindow || window > maxPairWindow {
				return security.InvalidInputError("worker invite --window must be between 10s and 15m")
			}

			resolvedPolicy := resolvePairPolicyPath(policyPath)
			pol, polErr := pairclient.LoadOptionalDevicePolicy(resolvedPolicy)
			if polErr != nil || !pol.RemotePairingEnabled || !pol.AllowsScope(pairclient.ScopeWorker) {
				return security.AuthDeniedError("worker pairing is disabled by device policy")
			}
			if trimmedRelay := strings.TrimSpace(relayURL); trimmedRelay != "" {
				u, uerr := url.Parse(trimmedRelay)
				if uerr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
					return security.InvalidInputError("worker invite --relay-url must be a valid http or https URL")
				}
				if len(pol.RelayURLs) > 0 && !slices.Contains(pol.RelayURLs, trimmedRelay) {
					return security.AuthDeniedError("worker invite --relay-url is not allowlisted by device policy")
				}
			}

			client := buildLocalPairClient(pairCommonOptions{
				stateDir:   stateDir,
				pairSock:   pairSock,
				policyPath: resolvedPolicy,
			})
			if err := client.CheckAvailable(); err != nil {
				return checkPairClientError(err)
			}
			if trimmedRelay := strings.TrimSpace(relayURL); trimmedRelay != "" {
				st, stErr := client.Status(cmd.Context())
				if stErr != nil {
					return checkPairClientError(stErr)
				}
				activeRelay := ""
				if st.RelayURL != nil {
					activeRelay = *st.RelayURL
				}
				if !strings.EqualFold(strings.TrimRight(trimmedRelay, "/"), strings.TrimRight(activeRelay, "/")) {
					return security.InvalidInputError("running oap-net-pair helper is configured with a different relay URL than --relay-url")
				}
			}

			var grantTTLSecs *uint64
			if ttl > 0 {
				secs := uint64(ttl.Seconds())
				grantTTLSecs = &secs
			}
			offer, err := client.OpenPairing(cmd.Context(), pairclient.OpenPairingRequest{
				Scope:        pairclient.ScopeWorker,
				TTLSecs:      uint64(window.Seconds()),
				GrantTTLSecs: grantTTLSecs,
				HostLabel:    label,
			})
			if err != nil {
				return checkPairClientError(err)
			}

			noRelay := pairclient.IsPlaceholderRelayURL(offer.RelayURL)
			if noRelay && len(offer.DirectAddrs) == 0 {
				_ = client.RejectPairing(cmd.Context(), pairclient.RejectPairingRequest{
					InviteID: offer.InviteID,
					Reason:   "unreachable invite without relay or direct addresses",
				})
				return security.InvalidInputError("worker invite has neither a configured relay URL nor direct peer addresses; start oap server with --pair-relay-url")
			}

			lingerEnabled, lingerWarning := checkSystemdLingerStatus()
			if !lingerEnabled && lingerWarning != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", lingerWarning)
			}
			var joinCmdParts []string
			joinCmdParts = append(joinCmdParts, "oap worker join")
			if noRelay {
				for _, da := range offer.DirectAddrs {
					quoted := da
					if strings.ContainsAny(da, "[]") {
						quoted = "'" + da + "'"
					}
					joinCmdParts = append(joinCmdParts, "--direct-addr", quoted)
				}
			}
			joinCmdParts = append(joinCmdParts, offer.Invite)
			joinCmd := strings.Join(joinCmdParts, " ")

			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"invite_id":      offer.InviteID,
					"invite":         offer.Invite,
					"scope":          pairclient.ScopeWorker,
					"worker_name":    label,
					"host_eid":       offer.HostEID,
					"relay_url":      offer.RelayURL,
					"direct_addrs":   offer.DirectAddrs,
					"join_command":   joinCmd,
					"linger_enabled": lingerEnabled,
					"linger_warning": lingerWarning,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Worker invite created (scope=%s, name=%s, invite_id=%s)\n", pairclient.ScopeWorker, label, offer.InviteID)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Run on worker host:\n  %s\n", joinCmd)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Then verify the 6-digit SAS shown on the worker and confirm locally via UDS: oap pair confirm <device-id> --sas <6-digits>")
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "required human-readable worker label")
	cmd.Flags().DurationVar(&ttl, "ttl", defaultPairGrantTTL, "worker peer grant lifetime (0 = no expiry until revoked)")
	cmd.Flags().DurationVar(&window, "window", defaultPairWindow, "single-use invite window (10s-15m)")
	cmd.Flags().StringVar(&relayURL, "relay-url", "", "optional blind relay URL override")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host state directory")
	cmd.Flags().StringVar(&pairSock, "pair-sock", "", "local oap-net-pair UDS socket path")
	cmd.Flags().StringVar(&policyPath, "policy-path", pairclient.DefaultPolicyPath(), "path to OS-protected device-policy.jsonc")
	return cmd
}

func newWorkerJoinCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		opts     workerOptions
		joinOnly bool
		noWait   bool
	)
	cmd := &cobra.Command{
		Use:   "join <pair-invite/1:...>",
		Short: "Join a control plane over post-quantum pairing with zero inbound ports",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWorkerJoinCmd(cmd, rootOpts, opts, args[0], joinOnly, noWait)
		},
	}
	bindWorkerRuntimeFlags(cmd, &opts)
	cmd.Flags().BoolVar(&joinOnly, "join-only", false, "complete PQ pairing enrollment and exit without starting the worker loop")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "reserve the invite and print the 6-digit SAS without waiting for host confirmation")
	return cmd
}

func runWorkerJoinCmd(cmd *cobra.Command, rootOpts *rootOptions, opts workerOptions, rawInvite string, joinOnly, noWait bool) error {
	parsed, err := pairclient.ParseInvite(rawInvite)
	if err != nil {
		return security.InvalidInputError("invalid worker pairing invite")
	}
	if parsed.Scope != pairclient.ScopeWorker {
		return security.AuthDeniedError("worker join strictly requires an oap_worker invite")
	}
	nowUnix := time.Now().Unix()
	if nowUnix > 0 && uint64(nowUnix) >= parsed.ExpiresAtUnix {
		return security.AuthDeniedError("worker pairing invite has expired")
	}
	if !joinOnly && !noWait {
		if handled, derr := applyWorkerDiscovery(cmd, rootOpts, &opts); derr != nil {
			return derr
		} else if handled {
			return nil
		}
		if strings.TrimSpace(opts.repoRoot) == "" && len(opts.discoveredRepos) == 0 && !opts.allowAnyRepo {
			return security.PathDeniedError("worker requires --repo-root or --discover-dirs unless --allow-any-repo is set")
		}
	}

	relayToken, err := readOptionalEnvToken(opts.pairRelayTokenEnv)
	if err != nil {
		return err
	}
	effectiveRelay := strings.TrimSpace(opts.pairRelayURL)
	if effectiveRelay == "" && !pairclient.IsPlaceholderRelayURL(parsed.RelayURL) {
		effectiveRelay = parsed.RelayURL
	}
	if pairclient.IsPlaceholderRelayURL(effectiveRelay) {
		effectiveRelay = ""
	}

	pairStateDir := defaultPairStateDir(opts.stateDir)
	mgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		SocketPath:     resolvePairSocketPath(opts.stateDir, opts.pairSock),
		StateDir:       pairStateDir,
		PolicyPath:     resolvePairPolicyPath(opts.pairPolicyPath),
		RelayURL:       effectiveRelay,
		RelayAuthToken: relayToken,
		RelayCACertDER: strings.TrimSpace(opts.pairRelayCACertDER),
		RelayOnly:      opts.pairRelayOnly,
		DefaultService: pairclient.ServiceWorker,
		DirectAddrs:    opts.pairDirectAddrs,
	})
	pairClient, workerEID, err := mgr.EnsureStarted(cmd.Context())
	if err != nil {
		return checkPairClientError(err)
	}
	defer func() { _ = mgr.Close() }()

	// Phase 1: reserve the single-use invite and obtain the 6-digit TLS EKM SAS immediately
	// so the operator can compare it out-of-band BEFORE confirming on the host.
	joinResp, err := pairClient.Join(cmd.Context(), pairclient.JoinRequest{
		Invite:          strings.TrimSpace(rawInvite),
		PeerLabel:       strings.TrimSpace(opts.id),
		DirectAddrs:     opts.pairDirectAddrs,
		WaitForDecision: false,
	})
	if err != nil {
		return checkPairClientError(err)
	}

	// Persist outbound host route immediately after Phase 1 succeeds so both `--no-wait`
	// and post-timeout restarts retain the relay URL and direct addresses for `pair://<eid>`.
	if saveErr := pairclient.SaveKnownHost(pairStateDir, pairclient.KnownHost{
		HostEID:     joinResp.HostEID,
		Label:       parsed.HostLabel,
		Scope:       pairclient.ScopeWorker,
		RelayURL:    effectiveRelay,
		DirectAddrs: opts.pairDirectAddrs,
	}); saveErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed to persist known host route: %v\n", saveErr)
	}

	if !rootOpts.jsonOutput {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Worker join reserved with host %s (0 inbound ports)\n", joinResp.HostEID)
		if workerEID != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Device ID:           %s\n", workerEID)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  6-digit TLS EKM SAS: %s\n", formatGroupedSAS(joinResp.SAS))
		if workerEID != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Confirm locally on host after verifying SAS matches:\n  oap pair confirm %s --sas %s\n", workerEID, joinResp.SAS)
		}
	}

	if noWait {
		if rootOpts.jsonOutput {
			return writeJSON(cmd.OutOrStdout(), map[string]any{
				"invite_id":     joinResp.InviteID,
				"host_eid":      joinResp.HostEID,
				"device_id":     workerEID,
				"sas":           joinResp.SAS,
				"sas_grouped":   formatGroupedSAS(joinResp.SAS),
				"waiting":       true,
				"inbound_ports": 0,
			})
		}
		return nil
	}

	// Phase 2: wait for local host confirmation by probing the authorized oap-worker tunnel
	// until it opens (without re-sending Join, preserving the exact displayed SAS on the host).
	if err := waitForPairedWorkerApproval(cmd.Context(), pairClient, joinResp.HostEID, parsed.ExpiresAtUnix); err != nil {
		return err
	}

	if joinOnly {
		if rootOpts.jsonOutput {
			return writeJSON(cmd.OutOrStdout(), map[string]any{
				"approved":      true,
				"invite_id":     joinResp.InviteID,
				"host_eid":      joinResp.HostEID,
				"device_id":     workerEID,
				"scope":         pairclient.ScopeWorker,
				"sas":           joinResp.SAS,
				"inbound_ports": 0,
			})
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Worker paired with host %s (scope=%s, sas=%s, 0 inbound ports)\n", joinResp.HostEID, pairclient.ScopeWorker, formatGroupedSAS(joinResp.SAS))
		return nil
	}

	opts.serverURL = "pair://" + joinResp.HostEID + "/" + pairclient.ServiceWorker
	sup := pairclient.NewSupervisor(pairclient.DefaultSupervisorConfig())
	return executeWorker(cmd, rootOpts, opts, pairClient, mgr, sup)
}

func waitForPairedWorkerApproval(ctx context.Context, client *pairclient.Client, hostEID string, expiresAtUnix uint64) error {
	waitDeadline := time.Now().Add(maxPairWindow + 5*time.Second)
	if expiresAtUnix > 0 {
		expTime := time.Unix(int64(expiresAtUnix), 0).Add(5 * time.Second) //nolint:gosec // invite expiration Unix timestamp from validated PairInvite (2026-12-23)
		if expTime.Before(waitDeadline) {
			waitDeadline = expTime
		}
	}
	waitCtx, cancel := context.WithDeadline(ctx, waitDeadline)
	defer cancel()

	target := "pair://" + hostEID + "/" + pairclient.ServiceWorker
	backoff := 200 * time.Millisecond
	for {
		probeCtx, pcancel := context.WithTimeout(waitCtx, 3*time.Second)
		conn, err := client.DialContext(probeCtx, "tcp", target)
		pcancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if errors.Is(err, pairclient.ErrPolicyDisabled) || errors.Is(err, pairclient.ErrNotSupported) {
			return checkPairClientError(err)
		}
		if waitCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return security.AuthDeniedError("timed out waiting for host local SAS confirmation")
		}
		timer := time.NewTimer(backoff)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return security.AuthDeniedError("timed out waiting for host local SAS confirmation")
		case <-timer.C:
		}
		if backoff < time.Second {
			backoff += 100 * time.Millisecond
		}
	}
}

func applyWorkerDiscovery(cmd *cobra.Command, rootOpts *rootOptions, opts *workerOptions) (bool, error) {
	if len(opts.discoverDirs) == 0 {
		return false, nil
	}
	discovered, derr := discoverLocalGitRepos(opts.discoverDirs, opts.discoverMaxDepth)
	if derr != nil {
		return false, derr
	}
	if opts.discoverOnly {
		if rootOpts.jsonOutput {
			return true, writeJSON(cmd.OutOrStdout(), map[string]any{
				"count": len(discovered),
				"repos": discovered,
			})
		}
		for _, repo := range discovered {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", repo.Name, repo.Path)
		}
		return true, nil
	}
	if len(discovered) == 0 {
		return false, security.PathDeniedError("worker --discover-dirs found no git repositories")
	}
	opts.labels = append(opts.labels, fmt.Sprintf("discovered_repos=%d", len(discovered)))
	paths := make([]string, 0, len(discovered))
	for _, repo := range discovered {
		paths = append(paths, repo.Path)
	}
	opts.discoveredRepos = paths
	return false, nil
}

func runWorkerCmd(cmd *cobra.Command, rootOpts *rootOptions, opts workerOptions) error {
	if handled, derr := applyWorkerDiscovery(cmd, rootOpts, &opts); derr != nil {
		return derr
	} else if handled {
		return nil
	}
	var (
		pairClient *pairclient.Client
		pairMgr    *pairclient.HelperManager
		sup        *pairclient.Supervisor
	)
	if strings.HasPrefix(strings.TrimSpace(opts.serverURL), "pair://") {
		relayToken, err := readOptionalEnvToken(opts.pairRelayTokenEnv)
		if err != nil {
			return err
		}
		pairStateDir := defaultPairStateDir(opts.stateDir)
		effectiveRelay := strings.TrimSpace(opts.pairRelayURL)
		directAddrs := opts.pairDirectAddrs
		if peerEID, _, perr := pairclient.ParsePairAddr(opts.serverURL, pairclient.ServiceWorker); perr == nil {
			if known, ok := pairclient.LookupKnownHost(pairStateDir, peerEID); ok {
				if effectiveRelay == "" && !pairclient.IsPlaceholderRelayURL(known.RelayURL) {
					effectiveRelay = known.RelayURL
				}
				if len(directAddrs) == 0 && len(known.DirectAddrs) > 0 {
					directAddrs = known.DirectAddrs
				}
			}
		}
		if pairclient.IsPlaceholderRelayURL(effectiveRelay) {
			effectiveRelay = ""
		}
		mgr := pairclient.NewHelperManager(pairclient.HelperConfig{
			SocketPath:     resolvePairSocketPath(opts.stateDir, opts.pairSock),
			StateDir:       pairStateDir,
			PolicyPath:     resolvePairPolicyPath(opts.pairPolicyPath),
			RelayURL:       effectiveRelay,
			RelayAuthToken: relayToken,
			RelayCACertDER: strings.TrimSpace(opts.pairRelayCACertDER),
			RelayOnly:      opts.pairRelayOnly,
			DefaultService: pairclient.ServiceWorker,
			DirectAddrs:    directAddrs,
		})
		started, _, err := mgr.EnsureStarted(cmd.Context())
		if err != nil {
			return checkPairClientError(err)
		}
		defer func() { _ = mgr.Close() }()
		pairClient = started
		pairMgr = mgr
		sup = pairclient.NewSupervisor(pairclient.DefaultSupervisorConfig())
	}
	return executeWorker(cmd, rootOpts, opts, pairClient, pairMgr, sup)
}

func executeWorker(cmd *cobra.Command, rootOpts *rootOptions, opts workerOptions, pairClient *pairclient.Client, pairMgr *pairclient.HelperManager, sup *pairclient.Supervisor) error {
	token, err := readOptionalEnvToken(opts.tokenEnv)
	if err != nil {
		return err
	}
	if strings.TrimSpace(opts.repoRoot) == "" && len(opts.discoveredRepos) == 0 && !opts.allowAnyRepo {
		return security.PathDeniedError("worker requires --repo-root or --discover-dirs unless --allow-any-repo is set")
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
		PairClient:        pairClient,
		PairHelperManager: pairMgr,
		Supervisor:        sup,
		ErrorLog:          cmd.ErrOrStderr(),
		Executor: &control.LocalSandboxExecutor{
			WorkRoot:         opts.workRoot,
			RepoRoot:         opts.repoRoot,
			AllowedRepos:     opts.discoveredRepos,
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
		// Headless worker jobs have no interactive prompt broker, so ask tool policies fail closed here.
		reg, mcpProxy, _, pricingEstimator, err = buildProxyComponents(configPath, spec.PlaceholderToken, nil, backstop, spec.Canary, nil, "")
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
