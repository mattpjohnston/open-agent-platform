// Package security provides linear-time RE2 secret scanning, egress symlink and
// canary checks, value-free boundary errors, and secret-checked audit logging.
package security

import (
	"errors"
	"fmt"
)

var (
	// ErrSecretDetected indicates a credential pattern was caught at a boundary.
	ErrSecretDetected = errors.New("secret detected")
	// ErrSymlinkEscape indicates an unsafe, broken, or looping symlink.
	ErrSymlinkEscape = errors.New("symlink escape detected")
	// ErrCanaryLeak indicates a runtime honey-token canary appeared in output.
	ErrCanaryLeak = errors.New("canary token leak detected")
	// ErrUnauthorized indicates missing or mismatched placeholder credentials.
	ErrUnauthorized = errors.New("unauthorized request")
	// ErrPathDenied indicates a path was blocked by policy or traversal checks.
	ErrPathDenied = errors.New("path denied")
	// ErrCircuitTripped indicates a chore-mode circuit breaker limit was reached.
	ErrCircuitTripped = errors.New("circuit breaker tripped")
	// ErrInvalidInput indicates malformed boundary configuration or parameters.
	ErrInvalidInput = errors.New("invalid boundary input")
	// ErrUpstreamFailed indicates a failure talking to an upstream service.
	ErrUpstreamFailed = errors.New("upstream request failed")
	// ErrPluginFailed indicates a failure running an external oap plugin.
	ErrPluginFailed = errors.New("external plugin failed")
	// ErrGateBlocked indicates governance pacing, window, or gate review blocked progression.
	ErrGateBlocked = errors.New("gate blocked")
	// ErrVerifyFailed indicates the repository verify command failed before publishing.
	ErrVerifyFailed = errors.New("verify failed")
	// ErrSpawnBlocked indicates parent/child spawn depth, fanout, or approval policy blocked creation.
	ErrSpawnBlocked = errors.New("spawn blocked")
	// ErrMCPDenied indicates an MCP server, tool, method, or repo config violated host policy.
	ErrMCPDenied = errors.New("mcp denied")
	// ErrWebhookDenied indicates webhook authentication, signature, or replay validation failed.
	ErrWebhookDenied = errors.New("webhook denied")
	// ErrScorerFailed indicates a benchmark scorer failed, timed out, or emitted invalid output.
	ErrScorerFailed = errors.New("scorer failed")
	// ErrOIDCDenied indicates enterprise OIDC/JWT or delegated token validation failed.
	ErrOIDCDenied = errors.New("oidc authentication denied")
)

// BoundaryError reports a classified failure without echoing raw untrusted inputs,
// credentials, headers, or payloads.
type BoundaryError struct {
	code     string
	reason   string
	sentinel error
}

// Error returns a strictly value-free error string.
func (e *BoundaryError) Error() string {
	if e == nil {
		return ""
	}
	if e.code == "" {
		return e.reason
	}
	if e.reason == "" {
		return e.code
	}
	return fmt.Sprintf("%s: %s", e.code, e.reason)
}

// Unwrap exposes the underlying sentinel error for errors.Is checks.
func (e *BoundaryError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.sentinel
}

// Code returns the machine-readable error code for boundary classification.
func (e *BoundaryError) Code() string {
	if e == nil {
		return ""
	}
	return e.code
}

// NewBoundaryError builds a value-free BoundaryError.
func NewBoundaryError(sentinel error, code, reason string) *BoundaryError {
	return &BoundaryError{
		code:     code,
		reason:   reason,
		sentinel: sentinel,
	}
}

// SecretBlockedError returns a value-free error naming only the matched rule and encoding.
func SecretBlockedError(rule, encoding string) *BoundaryError {
	return NewBoundaryError(
		ErrSecretDetected,
		"secret_detected",
		fmt.Sprintf("blocked by rule %s (%s)", rule, encoding),
	)
}

// SymlinkBlockedError returns a value-free error naming only the violation kind.
func SymlinkBlockedError(kind string) *BoundaryError {
	return NewBoundaryError(
		ErrSymlinkEscape,
		"symlink_escape",
		fmt.Sprintf("workspace contains %s", kind),
	)
}

// CanaryBlockedError returns a value-free error naming only the leak encoding.
func CanaryBlockedError(encoding string) *BoundaryError {
	return NewBoundaryError(
		ErrCanaryLeak,
		"canary_leak",
		fmt.Sprintf("honey-token canary detected (%s)", encoding),
	)
}

// AuthDeniedError returns a value-free authentication rejection.
func AuthDeniedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrUnauthorized, "unauthorized", reason)
}

// PathDeniedError returns a value-free path allowlist or traversal rejection.
func PathDeniedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrPathDenied, "path_denied", reason)
}

// CircuitTrippedError returns a value-free chore-mode circuit-breaker rejection.
func CircuitTrippedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrCircuitTripped, "circuit_tripped", reason)
}

// InvalidInputError returns a value-free input validation rejection.
func InvalidInputError(reason string) *BoundaryError {
	return NewBoundaryError(ErrInvalidInput, "invalid_input", reason)
}

// UpstreamFailedError returns a value-free upstream failure description.
func UpstreamFailedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrUpstreamFailed, "upstream_failed", reason)
}

// PluginFailedError returns a value-free external plugin failure description.
func PluginFailedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrPluginFailed, "plugin_failed", reason)
}

// GateBlockedError returns a value-free governance gate or pacing rejection.
func GateBlockedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrGateBlocked, "gate_blocked", reason)
}

// VerifyFailedError returns a value-free repository verification failure description.
func VerifyFailedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrVerifyFailed, "verify_failed", reason)
}

// SpawnBlockedError returns a value-free spawn depth, fanout, or approval gate rejection.
func SpawnBlockedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrSpawnBlocked, "spawn_blocked", reason)
}

// MCPDeniedError returns a value-free MCP policy or .mcp.json blocklist rejection.
func MCPDeniedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrMCPDenied, "mcp_denied", reason)
}

// WebhookDeniedError returns a value-free webhook authentication or replay rejection.
func WebhookDeniedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrWebhookDenied, "webhook_denied", reason)
}

// ScorerFailedError returns a value-free benchmark scorer failure description.
func ScorerFailedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrScorerFailed, "scorer_failed", reason)
}

// OIDCDeniedError returns a value-free OIDC JWT/JWKS or delegated token rejection.
func OIDCDeniedError(reason string) *BoundaryError {
	return NewBoundaryError(ErrOIDCDenied, "oidc_denied", reason)
}
