package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultPairGrantTTL = 24 * time.Hour
	defaultPairWindow   = 5 * time.Minute
	minPairWindow       = 10 * time.Second
	maxPairWindow       = 15 * time.Minute
	defaultTTYCols      = 80
	defaultTTYRows      = 24
)

type pairCommonOptions struct {
	stateDir   string
	pairSock   string
	policyPath string
}

type pairOpenOptions struct {
	scope    string
	ttl      time.Duration
	window   time.Duration
	relayURL string
	baseURL  string
	label    string
	cols     int
	rows     int
	wait     bool
}

func defaultPairStateDir(stateDir string) string {
	return filepath.Join(stateDir, "pair")
}

func resolvePairSocketPath(stateDir, explicit string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	if env := strings.TrimSpace(os.Getenv("OAP_PAIR_SOCK")); env != "" {
		return env
	}
	return filepath.Join(defaultPairStateDir(stateDir), "helper.sock")
}

func resolvePairPolicyPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	return pairclient.DefaultPolicyPath()
}

func normalizePairOpenScope(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "viewer", pairclient.ScopeViewer:
		return pairclient.ScopeViewer, nil
	case "operator", pairclient.ScopeOperator:
		return pairclient.ScopeOperator, nil
	default:
		return "", security.InvalidInputError("pair --scope must be viewer or operator")
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func normalizeSixDigitSAS(raw string) (string, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	if len(clean) != 6 {
		return "", security.InvalidInputError("pair confirm requires --sas <6-digits> matching the joining device")
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < '0' || clean[i] > '9' {
			return "", security.InvalidInputError("pair confirm --sas must contain exactly 6 digits")
		}
	}
	return clean, nil
}

func formatGroupedSAS(sas string) string {
	clean := strings.ReplaceAll(strings.TrimSpace(sas), " ", "")
	if len(clean) == 6 {
		return clean[:3] + " " + clean[3:]
	}
	return clean
}

func detectTerminalSize(w io.Writer, overrideCols, overrideRows int) (cols, rows int, isTTY bool) {
	if overrideCols > 0 && overrideRows > 0 {
		return overrideCols, overrideRows, true
	}
	f, ok := w.(*os.File)
	if !ok {
		return 0, 0, false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return 0, 0, false
	}
	cols = defaultTTYCols
	rows = defaultTTYRows
	if c, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && c > 0 {
		cols = c
	}
	if r, err := strconv.Atoi(strings.TrimSpace(os.Getenv("LINES"))); err == nil && r > 0 {
		rows = r
	}
	if overrideCols > 0 {
		cols = overrideCols
	}
	if overrideRows > 0 {
		rows = overrideRows
	}
	return cols, rows, true
}

func buildLocalPairClient(common pairCommonOptions) *pairclient.Client {
	return pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: resolvePairSocketPath(common.stateDir, common.pairSock),
		PolicyPath: resolvePairPolicyPath(common.policyPath),
		StateDir:   defaultPairStateDir(common.stateDir),
	})
}

func checkPairClientError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pairclient.ErrPolicyDisabled) {
		return security.AuthDeniedError("remote pairing is disabled by device policy")
	}
	if errors.Is(err, pairclient.ErrPermissionDenied) {
		return security.AuthDeniedError("pairing operation denied by local helper")
	}
	if errors.Is(err, pairclient.ErrNotSupported) {
		return fmt.Errorf("pairing not supported on this host (%w): install oap-net-pair or start oap server --enable-pairing", err)
	}
	return err
}

func newPairCmd(rootOpts *rootOptions) *cobra.Command {
	var common pairCommonOptions
	var openOpts pairOpenOptions

	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Open and manage local-first post-quantum device pairing via oap-net-pair",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPairOpenCmd(cmd, rootOpts, common, openOpts)
		},
	}

	cmd.PersistentFlags().StringVar(&common.stateDir, "state-dir", defaultStateDir(), "host state directory")
	cmd.PersistentFlags().StringVar(&common.pairSock, "pair-sock", "", "local oap-net-pair UDS socket path (defaults to OAP_PAIR_SOCK or <state-dir>/pair/helper.sock)")
	cmd.PersistentFlags().StringVar(&common.policyPath, "policy-path", pairclient.DefaultPolicyPath(), "path to OS-protected device-policy.jsonc")

	cmd.Flags().StringVar(&openOpts.scope, "scope", "viewer", "grant scope for paired device (viewer|operator)")
	cmd.Flags().DurationVar(&openOpts.ttl, "ttl", defaultPairGrantTTL, "paired peer grant lifetime (0 = no expiry until revoked)")
	cmd.Flags().DurationVar(&openOpts.window, "window", defaultPairWindow, "single-use pairing invite window (10s-15m)")
	cmd.Flags().StringVar(&openOpts.relayURL, "relay-url", "", "optional blind relay URL override when spawning oap-net-pair")
	cmd.Flags().StringVar(&openOpts.baseURL, "base-url", "", "optional PWA origin URL for #fragment pairing link")
	cmd.Flags().StringVar(&openOpts.label, "label", "", "optional host label embedded in invite (defaults to hostname)")
	cmd.Flags().IntVar(&openOpts.cols, "cols", 0, "override terminal columns for QR width check")
	cmd.Flags().IntVar(&openOpts.rows, "rows", 0, "override terminal rows for QR height check")
	cmd.Flags().BoolVar(&openOpts.wait, "wait", false, "wait for a remote device to reserve the invite and display the 6-digit TLS EKM SAS")

	cmd.AddCommand(
		newPairConfirmCmd(rootOpts, &common),
		newPairRejectCmd(rootOpts, &common),
		newPairRevokeCmd(rootOpts, &common),
		newPairStatusCmd(rootOpts, &common),
		newPairPeersCmd(rootOpts, &common),
	)
	return cmd
}

func runPairOpenCmd(cmd *cobra.Command, rootOpts *rootOptions, common pairCommonOptions, opts pairOpenOptions) error {
	scope, err := normalizePairOpenScope(opts.scope)
	if err != nil {
		return err
	}
	if opts.ttl < 0 {
		return security.InvalidInputError("pair --ttl must be non-negative")
	}
	if opts.window < minPairWindow || opts.window > maxPairWindow {
		return security.InvalidInputError("pair --window must be between 10s and 15m")
	}

	policyPath := resolvePairPolicyPath(common.policyPath)
	pol, polErr := pairclient.LoadOptionalDevicePolicy(policyPath)
	if polErr != nil || !pol.RemotePairingEnabled || !pol.AllowsScope(scope) {
		return security.AuthDeniedError("remote pairing or requested scope is disabled by device policy")
	}
	expectedRelay := strings.TrimSpace(opts.relayURL)
	if expectedRelay != "" {
		u, uerr := url.Parse(expectedRelay)
		if uerr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return security.InvalidInputError("pair --relay-url must be a valid http or https URL")
		}
		if len(pol.RelayURLs) > 0 && !slices.Contains(pol.RelayURLs, expectedRelay) {
			return security.AuthDeniedError("pair --relay-url is not allowlisted by device policy")
		}
	}

	client := buildLocalPairClient(common)
	if err := client.CheckAvailable(); err != nil {
		return checkPairClientError(err)
	}
	if expectedRelay != "" {
		st, stErr := client.Status(cmd.Context())
		if stErr != nil {
			return checkPairClientError(stErr)
		}
		activeRelay := ""
		if st.RelayURL != nil {
			activeRelay = *st.RelayURL
		}
		if !strings.EqualFold(strings.TrimRight(expectedRelay, "/"), strings.TrimRight(activeRelay, "/")) {
			return security.InvalidInputError("running oap-net-pair helper is configured with a different relay URL than --relay-url")
		}
	}

	hostLabel := strings.TrimSpace(opts.label)
	if hostLabel == "" {
		if h, herr := os.Hostname(); herr == nil {
			hostLabel = strings.TrimSpace(h)
		}
	}
	hostLabel = truncateUTF8Bytes(hostLabel, 64)

	var grantTTLSecs *uint64
	if opts.ttl > 0 {
		secs := uint64(opts.ttl.Seconds())
		grantTTLSecs = &secs
	}
	cols, rows, isTTY := detectTerminalSize(cmd.OutOrStdout(), opts.cols, opts.rows)
	req := pairclient.OpenPairingRequest{
		Scope:           scope,
		TTLSecs:         uint64(opts.window.Seconds()),
		GrantTTLSecs:    grantTTLSecs,
		HostLabel:       hostLabel,
		BaseFragmentURL: strings.TrimSpace(opts.baseURL),
	}
	if isTTY && !rootOpts.jsonOutput {
		req.TerminalCols = cols
		req.TerminalRows = rows
	}

	offer, err := client.OpenPairing(cmd.Context(), req)
	if err != nil {
		return checkPairClientError(err)
	}

	var pending *pairclient.PendingInvite
	if opts.wait {
		if !rootOpts.jsonOutput {
			printPairingOffer(cmd.OutOrStdout(), offer, scope)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Waiting for peer to connect and derive 6-digit TLS EKM SAS...")
		}
		p, werr := waitForPendingInviteReservation(cmd.Context(), client, offer.InviteID, opts.window)
		if werr != nil {
			return werr
		}
		pending = p
	}

	if rootOpts.jsonOutput {
		payload := map[string]any{
			"invite_id":        offer.InviteID,
			"invite":           offer.Invite,
			"scope":            scope,
			"host_eid":         offer.HostEID,
			"relay_url":        offer.RelayURL,
			"direct_addrs":     offer.DirectAddrs,
			"fragment_url":     offer.FragmentURL,
			"window_secs":      uint64(opts.window.Seconds()),
			"local_uds_verify": true,
		}
		if pending != nil {
			payload["pending"] = pending
			if pending.PendingSAS != nil {
				payload["sas"] = *pending.PendingSAS
				payload["sas_grouped"] = formatGroupedSAS(*pending.PendingSAS)
			}
			if pending.ReservedBy != nil {
				payload["peer_eid"] = *pending.ReservedBy
			}
		}
		return writeJSON(cmd.OutOrStdout(), payload)
	}

	if !opts.wait {
		printPairingOffer(cmd.OutOrStdout(), offer, scope)
	}
	if pending != nil && pending.ReservedBy != nil && pending.PendingSAS != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nIncoming pairing request from %s\n", *pending.ReservedBy)
		if pending.PeerLabel != nil && *pending.PeerLabel != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Peer label: %s\n", *pending.PeerLabel)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  6-digit TLS EKM SAS: %s\n", formatGroupedSAS(*pending.PendingSAS))
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Confirm locally over UDS: oap pair confirm %s --sas %s\n", *pending.ReservedBy, *pending.PendingSAS)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Reject locally over UDS:  oap pair reject %s\n", *pending.ReservedBy)
	}
	return nil
}

func printPairingOffer(w io.Writer, offer *pairclient.OpenPairingResponse, scope string) {
	if offer.QR != "" {
		_, _ = fmt.Fprintln(w, offer.QR)
	} else if offer.QRError != "" {
		_, _ = fmt.Fprintf(w, "QR omitted (%s); use the pasteable invite below.\n", offer.QRError)
	}
	_, _ = fmt.Fprintf(w, "Invite ID: %s\n", offer.InviteID)
	_, _ = fmt.Fprintf(w, "Scope:     %s\n", scope)
	_, _ = fmt.Fprintf(w, "Invite:    %s\n", offer.Invite)
	if offer.FragmentURL != "" {
		_, _ = fmt.Fprintf(w, "PWA URL:   %s\n", offer.FragmentURL)
	}
	_, _ = fmt.Fprintln(w, "Check incoming SAS with: oap pair status")
	_, _ = fmt.Fprintln(w, "Confirm locally with:    oap pair confirm <device-id> --sas <6-digits>")
}

func waitForPendingInviteReservation(ctx context.Context, client *pairclient.Client, inviteID string, timeout time.Duration) (*pairclient.PendingInvite, error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		st, err := client.Status(waitCtx)
		if err != nil {
			return nil, checkPairClientError(err)
		}
		for i := range st.PendingInvites {
			inv := st.PendingInvites[i]
			if inv.InviteID == inviteID && inv.ReservedBy != nil && inv.PendingSAS != nil {
				return &inv, nil
			}
		}
		select {
		case <-waitCtx.Done():
			return nil, waitCtx.Err()
		case <-ticker.C:
		}
	}
}

func resolvePendingInvite(st *pairclient.Status, deviceOrInvite, explicitInvite string) (*pairclient.PendingInvite, error) {
	query := strings.TrimSpace(deviceOrInvite)
	explicit := strings.TrimSpace(explicitInvite)
	var matches []pairclient.PendingInvite
	for _, inv := range st.PendingInvites {
		if explicit != "" && inv.InviteID != explicit {
			continue
		}
		if inv.InviteID == query {
			matches = append(matches, inv)
			continue
		}
		if inv.ReservedBy != nil {
			eid := *inv.ReservedBy
			if eid == query || (len(query) >= 6 && strings.HasPrefix(strings.ToLower(eid), strings.ToLower(query))) {
				matches = append(matches, inv)
			}
		}
	}
	if len(matches) == 0 {
		return nil, security.InvalidInputError("no matching pending pairing reservation found")
	}
	if len(matches) > 1 {
		return nil, security.InvalidInputError("ambiguous device id; specify full peer id or --invite")
	}
	return &matches[0], nil
}

func newPairConfirmCmd(rootOpts *rootOptions, common *pairCommonOptions) *cobra.Command {
	var (
		sasFlag  string
		inviteID string
	)
	cmd := &cobra.Command{
		Use:   "confirm <device-id>",
		Short: "Confirm a pending pairing reservation strictly over the local UDS",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := buildLocalPairClient(*common)
			st, err := client.Status(cmd.Context())
			if err != nil {
				return checkPairClientError(err)
			}
			inv, err := resolvePendingInvite(st, args[0], inviteID)
			if err != nil {
				return err
			}
			if inv.ReservedBy == nil || inv.PendingSAS == nil {
				return security.InvalidInputError("pending invite has not been reserved by a connecting peer yet")
			}
			sas, sasErr := normalizeSixDigitSAS(sasFlag)
			if sasErr != nil {
				return sasErr
			}
			if err := client.ConfirmPairing(cmd.Context(), pairclient.ConfirmPairingRequest{
				InviteID: inv.InviteID,
				PeerEID:  *inv.ReservedBy,
				SAS:      sas,
			}); err != nil {
				return checkPairClientError(err)
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"confirmed": true,
					"invite_id": inv.InviteID,
					"peer_eid":  *inv.ReservedBy,
					"scope":     inv.Scope,
					"sas":       sas,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Confirmed peer %s (scope=%s, sas=%s)\n", *inv.ReservedBy, inv.Scope, formatGroupedSAS(sas))
			return nil
		},
	}
	cmd.Flags().StringVar(&sasFlag, "sas", "", "6-digit TLS EKM SAS code displayed on both devices")
	cmd.Flags().StringVar(&inviteID, "invite", "", "optional explicit invite ID")
	return cmd
}

func newPairRejectCmd(rootOpts *rootOptions, common *pairCommonOptions) *cobra.Command {
	var (
		inviteID string
		reason   string
	)
	cmd := &cobra.Command{
		Use:   "reject <device-id>",
		Short: "Reject a pending pairing reservation strictly over the local UDS",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := buildLocalPairClient(*common)
			st, err := client.Status(cmd.Context())
			if err != nil {
				return checkPairClientError(err)
			}
			inv, err := resolvePendingInvite(st, args[0], inviteID)
			if err != nil {
				return err
			}
			if err := client.RejectPairing(cmd.Context(), pairclient.RejectPairingRequest{
				InviteID: inv.InviteID,
				Reason:   strings.TrimSpace(reason),
			}); err != nil {
				return checkPairClientError(err)
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"rejected":  true,
					"invite_id": inv.InviteID,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Rejected pending pairing invite %s\n", inv.InviteID)
			return nil
		},
	}
	cmd.Flags().StringVar(&inviteID, "invite", "", "optional explicit invite ID")
	cmd.Flags().StringVar(&reason, "reason", "", "optional rejection reason")
	return cmd
}

func newPairRevokeCmd(rootOpts *rootOptions, common *pairCommonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <device-id>",
		Short: "Revoke a paired peer grant and close its active tunnels",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := buildLocalPairClient(*common)
			query := strings.TrimSpace(args[0])
			targetEID := query
			if len(query) != 64 {
				st, err := client.Status(cmd.Context())
				if err != nil {
					return checkPairClientError(err)
				}
				var matches []string
				for _, eid := range st.ActivePeers {
					if eid == query || (len(query) >= 6 && strings.HasPrefix(strings.ToLower(eid), strings.ToLower(query))) {
						matches = append(matches, eid)
					}
				}
				if len(matches) == 0 {
					return security.InvalidInputError("no matching active paired peer found")
				}
				if len(matches) > 1 {
					return security.InvalidInputError("ambiguous peer prefix; specify full 64-char device id")
				}
				targetEID = matches[0]
			}
			if err := client.RevokePeer(cmd.Context(), targetEID); err != nil {
				return checkPairClientError(err)
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"revoked":  true,
					"peer_eid": targetEID,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Revoked paired peer %s\n", targetEID)
			return nil
		},
	}
}

func newPairStatusCmd(rootOpts *rootOptions, common *pairCommonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Inspect local oap-net-pair status, device policy, and pending SAS codes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := buildLocalPairClient(*common)
			st, err := client.Status(cmd.Context())
			if err != nil {
				statusLabel := ""
				switch {
				case errors.Is(err, pairclient.ErrPolicyDisabled):
					statusLabel = "policy_disabled"
				case errors.Is(err, pairclient.ErrNotSupported):
					statusLabel = "not_supported"
				default:
					return checkPairClientError(err)
				}
				if rootOpts.jsonOutput {
					return writeJSON(cmd.OutOrStdout(), map[string]any{
						"available":      false,
						"status":         statusLabel,
						"policy_enabled": statusLabel != "policy_disabled",
					})
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap pair status: unavailable (%s)\n", statusLabel)
				return nil
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"available":       true,
					"status":          "ok",
					"endpoint_id":     st.EndpointID,
					"endpoint_online": st.EndpointOnline,
					"relay_url":       st.RelayURL,
					"direct_addrs":    st.DirectAddrs,
					"policy_enabled":  st.PolicyEnabled,
					"active_peers":    st.ActivePeers,
					"pending_invites": st.PendingInvites,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Endpoint ID:    %s\n", st.EndpointID)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Online:         %v\n", st.EndpointOnline)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Policy enabled: %v\n", st.PolicyEnabled)
			if st.RelayURL != nil && *st.RelayURL != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Relay URL:      %s\n", *st.RelayURL)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Active peers:   %d\n", len(st.ActivePeers))
			if len(st.PendingInvites) > 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nPending pairing reservations:")
				for _, inv := range st.PendingInvites {
					peer := "(waiting for peer)"
					if inv.ReservedBy != nil {
						peer = *inv.ReservedBy
					}
					sas := "-"
					if inv.PendingSAS != nil {
						sas = formatGroupedSAS(*inv.PendingSAS)
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  invite=%s scope=%s peer=%s sas=%s\n", inv.InviteID, inv.Scope, peer, sas)
				}
			}
			return nil
		},
	}
}

func newPairPeersCmd(rootOpts *rootOptions, common *pairCommonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "peers",
		Short: "List active paired peers authorized on this host",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := buildLocalPairClient(*common)
			peers, err := client.ListPeers(cmd.Context())
			if err != nil {
				return checkPairClientError(err)
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), peers)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "PEER_ID\tSCOPE\tLABEL\tEXPIRES")
			for _, p := range peers {
				scope := p.Scope
				if scope == "" {
					scope = "-"
				}
				label := p.Label
				if label == "" {
					label = "-"
				}
				expires := "never"
				if p.ExpiresAtUnix != nil {
					expires = time.Unix(int64(*p.ExpiresAtUnix), 0).UTC().Format(time.RFC3339) //nolint:gosec // Unix seconds timestamp from local trusted_peers.json (2026-12-23)
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.PeerEID, scope, label, expires)
			}
			return tw.Flush()
		},
	}
}
