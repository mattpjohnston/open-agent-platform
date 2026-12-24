// Package pairclient provides a pure-stdlib, zero-CGO Go client for the process-isolated
// oap-net-pair (pair-net-helper) daemon, fail-closed OS device-policy.jsonc validation,
// lazy helper process management, and a single connection supervisor.
package pairclient

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	// ErrNotSupported indicates that pairing is unavailable on this host (for example,
	// oap-net-pair is not installed or its UDS socket is absent).
	ErrNotSupported = errors.New("pair transport not supported")
	// ErrPolicyDisabled indicates that device-policy.jsonc disabled remote pairing or failed closed.
	ErrPolicyDisabled = errors.New("remote pairing disabled by device policy")
	// ErrPermissionDenied indicates that oap-net-pair rejected the request with status 403
	// or a local socket failed symlink/permission verification.
	ErrPermissionDenied = errors.New("pair helper permission denied")
)

const (
	// ScopeBaroReadOnly grants Baro telemetry read-only access.
	ScopeBaroReadOnly = "baro_read_only"
	// ScopeViewer grants read-only OAP run/log/diff/gate visibility.
	ScopeViewer = "oap_viewer"
	// ScopeOperator grants OAP operator control (view runs, approve gates, steer runs; never pairing admin).
	ScopeOperator = "oap_operator"
	// ScopeWorker grants non-admin headless OAP worker WebSocket enrollment (/ws/worker only).
	ScopeWorker = "oap_worker"

	// ServiceViewer is the logical tunnel service name for OapViewer streams.
	ServiceViewer = "oap-viewer"
	// ServiceOperator is the logical tunnel service name for OapOperator streams.
	ServiceOperator = "oap-operator"
	// ServiceWorker is the logical tunnel service name for OapWorker streams.
	ServiceWorker = "oap-worker"

	// CapabilityReadRuns matches pair-core Capability::OapReadRuns.
	CapabilityReadRuns = "oap_read_runs"
	// CapabilitySteerRun matches pair-core Capability::OapSteerRun.
	CapabilitySteerRun = "oap_steer_run"
	// CapabilityWorkerSession matches pair-core Capability::OapWorkerSession.
	CapabilityWorkerSession = "oap_worker_session"

	pairInvitePrefix = "pair-invite/1:"
	inviteVersionV1  = 1
	flagHasTailscale = 0x01
	flagHasHostLabel = 0x02
	allowedFlagMask  = flagHasTailscale | flagHasHostLabel
	maxInviteURLLen  = 512
	maxInviteLblLen  = 64
)

// DevicePolicy mirrors pair-core's fail-closed device-policy.jsonc schema.
type DevicePolicy struct {
	RemotePairingEnabled     bool     `json:"remote_pairing_enabled"`
	AllowedScopes            []string `json:"allowed_scopes"`
	AllowClassicalRelayProxy bool     `json:"allow_classical_relay_proxy"`
	AllowLanMdns             bool     `json:"allow_lan_mdns"`
	RelayURLs                []string `json:"relay_urls"`
	MaxGrantTTLSecs          *uint64  `json:"max_grant_ttl_secs"`
}

// DisabledPolicy returns a fail-closed policy with remote pairing disabled.
func DisabledPolicy() DevicePolicy {
	return DevicePolicy{
		RemotePairingEnabled: false,
	}
}

// DefaultWorkstationPolicy returns the default local policy when no OS policy file exists.
func DefaultWorkstationPolicy() DevicePolicy {
	return DevicePolicy{
		RemotePairingEnabled: true,
		AllowedScopes: []string{
			ScopeBaroReadOnly,
			ScopeViewer,
			ScopeOperator,
			ScopeWorker,
		},
	}
}

// AllowsScope reports whether p permits remote pairing for scope.
func (p DevicePolicy) AllowsScope(scope string) bool {
	if !p.RemotePairingEnabled {
		return false
	}
	return slices.Contains(p.AllowedScopes, scope)
}

// DefaultPolicyPath returns the default OS-protected device-policy.jsonc location
// (or OAP_PAIR_POLICY_PATH when explicitly overridden).
func DefaultPolicyPath() string {
	if override := strings.TrimSpace(os.Getenv("OAP_PAIR_POLICY_PATH")); override != "" {
		return override
	}
	return defaultOSPolicyPath()
}

// LoadOptionalDevicePolicy loads an OS-protected device-policy.jsonc file with fail-closed semantics.
//
// If path does not exist, DefaultWorkstationPolicy is returned with a nil error.
// If path is a symlink, group/world-writable, malformed JSONC, contains unknown fields,
// or has invalid types, DisabledPolicy is returned alongside a non-nil error.
func LoadOptionalDevicePolicy(path string) (DevicePolicy, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultWorkstationPolicy(), nil
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return DefaultWorkstationPolicy(), nil
	}
	return LoadRequiredDevicePolicy(path)
}

// LoadRequiredDevicePolicy loads path strictly, failing closed on missing files or any validation error.
func LoadRequiredDevicePolicy(path string) (DevicePolicy, error) {
	raw, err := readVerifiedPolicyFile(path)
	if err != nil {
		return DisabledPolicy(), err
	}
	policy, err := ParseDevicePolicyJSONC(raw)
	if err != nil {
		return DisabledPolicy(), fmt.Errorf("parse device policy %s: %w", path, err)
	}
	return policy, nil
}

type rawDevicePolicy struct {
	RemotePairingEnabled     *bool    `json:"remote_pairing_enabled"`
	AllowedScopes            []string `json:"allowed_scopes"`
	AllowClassicalRelayProxy bool     `json:"allow_classical_relay_proxy"`
	AllowLanMdns             bool     `json:"allow_lan_mdns"`
	RelayURLs                []string `json:"relay_urls"`
	MaxGrantTTLSecs          *uint64  `json:"max_grant_ttl_secs"`
}

func isValidGrantScope(scope string) bool {
	switch scope {
	case ScopeBaroReadOnly, ScopeViewer, ScopeOperator, ScopeWorker:
		return true
	default:
		return false
	}
}

// ParseDevicePolicyJSONC strips JSONC comments and decodes a strict DevicePolicy.
func ParseDevicePolicyJSONC(raw []byte) (DevicePolicy, error) {
	stripped, err := stripJSONCComments(raw)
	if err != nil {
		return DisabledPolicy(), err
	}

	var parsed rawDevicePolicy
	dec := json.NewDecoder(bytes.NewReader(stripped))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return DisabledPolicy(), fmt.Errorf("decode jsonc: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return DisabledPolicy(), errors.New("trailing tokens in device-policy.jsonc")
	}
	if parsed.RemotePairingEnabled == nil {
		return DisabledPolicy(), errors.New("missing required field remote_pairing_enabled")
	}

	scopes := parsed.AllowedScopes
	if scopes == nil {
		scopes = DefaultWorkstationPolicy().AllowedScopes
	} else {
		for _, s := range scopes {
			if !isValidGrantScope(s) {
				return DisabledPolicy(), fmt.Errorf("unknown grant scope %q in device-policy.jsonc", s)
			}
		}
	}

	for _, rawURL := range parsed.RelayURLs {
		parsedURL, err := url.Parse(rawURL)
		if err != nil || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") || parsedURL.Host == "" {
			return DisabledPolicy(), fmt.Errorf("invalid relay url %q in device-policy.jsonc", rawURL)
		}
	}
	return DevicePolicy{
		RemotePairingEnabled:     *parsed.RemotePairingEnabled,
		AllowedScopes:            scopes,
		AllowClassicalRelayProxy: parsed.AllowClassicalRelayProxy,
		AllowLanMdns:             parsed.AllowLanMdns,
		RelayURLs:                parsed.RelayURLs,
		MaxGrantTTLSecs:          parsed.MaxGrantTTLSecs,
	}, nil
}

func stripJSONCComments(input []byte) ([]byte, error) {
	out := make([]byte, 0, len(input))
	inString := false
	escaped := false

	for i := 0; i < len(input); {
		b := input[i]
		if inString {
			out = append(out, b)
			i++
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
			continue
		}

		if b == '"' {
			inString = true
			out = append(out, b)
			i++
			continue
		}

		if b == '/' && i+1 < len(input) && input[i+1] == '/' {
			i += 2
			for i < len(input) && input[i] != '\n' {
				i++
			}
			continue
		}

		if b == '/' && i+1 < len(input) && input[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < len(input) {
				if input[i] == '*' && input[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				if input[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated block comment in device-policy.jsonc")
			}
			continue
		}

		out = append(out, b)
		i++
	}

	return out, nil
}

// IsPlaceholderRelayURL reports whether raw is empty or the portless localhost placeholder
// emitted by oap-net-pair when started without an explicit --relay-url.
// Explicit-port local relays (such as https://localhost:40801/ from pair-relay --dev-localhost)
// are NOT placeholders.
func IsPlaceholderRelayURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if (u.Scheme == "https" || u.Scheme == "http") && strings.EqualFold(u.Hostname(), "localhost") && u.Port() == "" && (u.Path == "" || u.Path == "/") {
		return true
	}
	return false
}

// ParsePairAddr parses a dial address into (peerEID, service).
//
// Supported forms:
//   - "pair://<peer_eid>/<service>"
//   - "<peer_eid>/<service>"
//   - "<peer_eid>:<port>" (stripping host:port added by net/http or websocket dialers, using defaultService)
//   - "<peer_eid>" (using defaultService)
func ParsePairAddr(addr, defaultService string) (peerEID, service string, err error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", "", errors.New("empty pair address")
	}

	if strings.HasPrefix(trimmed, "pair://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("parse pair addr %q: %w", addr, err)
		}
		host := u.Hostname()
		svc := strings.TrimPrefix(u.Path, "/")
		if svc == "" {
			svc = defaultService
		}
		if host == "" || svc == "" {
			return "", "", fmt.Errorf("pair addr %q requires peer_eid and service", addr)
		}
		return host, svc, nil
	}

	if host, svc, ok := strings.Cut(trimmed, "/"); ok {
		if host == "" || svc == "" {
			return "", "", fmt.Errorf("pair addr %q requires peer_eid and service", addr)
		}
		return host, svc, nil
	}

	// net/http.Transport appends ":80" or ":443" to hostnames before calling DialContext.
	host := trimmed
	if h, _, ok := strings.Cut(trimmed, ":"); ok {
		host = h
	}
	if host == "" || defaultService == "" {
		return "", "", fmt.Errorf("pair addr %q missing service (set DefaultService)", addr)
	}
	return host, defaultService, nil
}

// ParsedInvite contains non-secret metadata decoded from a compact pair-invite/1:... token
// or #fragment URL. The 256-bit join_token is intentionally omitted so it can never be logged.
type ParsedInvite struct {
	HostEID       string
	RelayURL      string
	TailscaleURL  string
	HostLabel     string
	Scope         string
	ExpiresAtUnix uint64
}

// ParseInvite validates and decodes a pair-invite/1:<base64url> token or #fragment URL
// using the exact binary framing from pair-core.
func ParseInvite(input string) (*ParsedInvite, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("empty pairing invite")
	}

	var b64 string
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Fragment == "" {
			return nil, errors.New("invite URL missing #fragment payload")
		}
		frag := strings.TrimPrefix(u.Fragment, pairInvitePrefix)
		b64 = frag
	} else {
		var ok bool
		b64, ok = strings.CutPrefix(trimmed, pairInvitePrefix)
		if !ok {
			return nil, errors.New("invalid invite prefix: expected pair-invite/1")
		}
	}

	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url invite payload: %w", err)
	}
	return parseInviteBinary(raw)
}

func parseInviteBinary(raw []byte) (*ParsedInvite, error) {
	if len(raw) < 77 {
		return nil, fmt.Errorf("invite too short: %d bytes", len(raw))
	}
	if raw[0] != inviteVersionV1 {
		return nil, fmt.Errorf("unsupported invite version %d", raw[0])
	}
	flags := raw[1]
	if flags&^allowedFlagMask != 0 {
		return nil, fmt.Errorf("unknown invite flags %#x", flags)
	}
	scope, ok := scopeFromWireByte(raw[2])
	if !ok {
		return nil, fmt.Errorf("unknown invite scope byte %d", raw[2])
	}

	hostEID := hex.EncodeToString(raw[3:35])
	// raw[35:67] is the 32-byte secret join_token; intentionally not retained in ParsedInvite.
	expiresAt := binary.BigEndian.Uint64(raw[67:75])

	cursor := 75
	relayURL, err := readInviteU16String(raw, &cursor, "relay_url")
	if err != nil {
		return nil, err
	}
	if err := validateInviteURL(relayURL, false); err != nil {
		return nil, err
	}

	var tailscaleURL string
	if flags&flagHasTailscale != 0 {
		tailscaleURL, err = readInviteU16String(raw, &cursor, "tailscale_url")
		if err != nil {
			return nil, err
		}
		if err := validateInviteURL(tailscaleURL, true); err != nil {
			return nil, err
		}
	}

	var hostLabel string
	if flags&flagHasHostLabel != 0 {
		if cursor >= len(raw) {
			return nil, errors.New("truncated host_label length")
		}
		labelLen := int(raw[cursor])
		cursor++
		if labelLen > maxInviteLblLen {
			return nil, fmt.Errorf("host_label too long: %d bytes", labelLen)
		}
		if cursor+labelLen > len(raw) {
			return nil, errors.New("truncated host_label")
		}
		labelBytes := raw[cursor : cursor+labelLen]
		if !utf8.Valid(labelBytes) {
			return nil, errors.New("invalid host_label utf8")
		}
		hostLabel = string(labelBytes)
		cursor += labelLen
	}

	if cursor != len(raw) {
		return nil, fmt.Errorf("trailing bytes in invite payload: %d extra bytes", len(raw)-cursor)
	}

	return &ParsedInvite{
		HostEID:       hostEID,
		RelayURL:      relayURL,
		TailscaleURL:  tailscaleURL,
		HostLabel:     hostLabel,
		Scope:         scope,
		ExpiresAtUnix: expiresAt,
	}, nil
}

func scopeFromWireByte(b byte) (string, bool) {
	switch b {
	case 1:
		return ScopeBaroReadOnly, true
	case 2:
		return ScopeViewer, true
	case 3:
		return ScopeOperator, true
	case 4:
		return ScopeWorker, true
	default:
		return "", false
	}
}

func readInviteU16String(raw []byte, cursor *int, field string) (string, error) {
	if *cursor+2 > len(raw) {
		return "", fmt.Errorf("truncated %s length", field)
	}
	n := int(binary.BigEndian.Uint16(raw[*cursor : *cursor+2]))
	*cursor += 2
	if n == 0 || n > maxInviteURLLen {
		return "", fmt.Errorf("invalid %s length %d", field, n)
	}
	if *cursor+n > len(raw) {
		return "", fmt.Errorf("truncated %s", field)
	}
	s := raw[*cursor : *cursor+n]
	if !utf8.Valid(s) {
		return "", fmt.Errorf("invalid %s utf8", field)
	}
	*cursor += n
	return string(s), nil
}

func validateInviteURL(rawURL string, requireHTTPS bool) error {
	if len(rawURL) > maxInviteURLLen {
		return errors.New("invite url exceeds maximum length")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid invite url %q", rawURL)
	}
	if requireHTTPS {
		if u.Scheme != "https" {
			return fmt.Errorf("invite tailscale url %q must use https", rawURL)
		}
		return nil
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("invite relay url %q must use https or http", rawURL)
	}
	return nil
}
