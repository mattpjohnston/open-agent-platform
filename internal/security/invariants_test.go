package security

import (
	"errors"
	"strings"
	"testing"
)

func TestBoundaryErrorAndInvariants(t *testing.T) {
	if err := CheckInvariant(true, "ok"); err != nil {
		t.Fatalf("expected nil when invariant holds, got %v", err)
	}

	err := CheckInvariant(false, "craft limit invariant broken")
	if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "craft limit invariant broken") {
		t.Fatalf("unexpected failed invariant error: %v", err)
	}

	emptyReason := CheckInvariant(false, "")
	if !errors.Is(emptyReason, ErrInvalidInput) || !strings.Contains(emptyReason.Error(), "runtime invariant violated") {
		t.Fatalf("unexpected default invariant message: %v", emptyReason)
	}

	var nilBE *BoundaryError
	if nilBE.Error() != "" || nilBE.Unwrap() != nil {
		t.Fatalf("unexpected nil BoundaryError behavior: msg=%q unwrap=%v", nilBE.Error(), nilBE.Unwrap())
	}

	codeOnly := NewBoundaryError(ErrInvalidInput, "only_code", "")
	if codeOnly.Error() != "only_code" {
		t.Fatalf("expected code-only formatting, got %q", codeOnly.Error())
	}
	reasonOnly := NewBoundaryError(ErrInvalidInput, "", "only_reason")
	if reasonOnly.Error() != "only_reason" {
		t.Fatalf("expected reason-only formatting, got %q", reasonOnly.Error())
	}
	both := NewBoundaryError(ErrPluginFailed, "c", "r")
	if both.Error() != "c: r" || !errors.Is(both, ErrPluginFailed) {
		t.Fatalf("unexpected BoundaryError formatting/unwrap: %q unwrap=%v", both.Error(), both.Unwrap())
	}

	cases := []struct {
		err      error
		sentinel error
		substr   string
	}{
		{SecretBlockedError("github_pat", "raw"), ErrSecretDetected, "github_pat"},
		{SymlinkBlockedError("escaping_symlink"), ErrSymlinkEscape, "escaping_symlink"},
		{CanaryBlockedError("base64"), ErrCanaryLeak, "base64"},
		{AuthDeniedError("bad token"), ErrUnauthorized, "bad token"},
		{PathDeniedError("denied path"), ErrPathDenied, "denied path"},
		{CircuitTrippedError("tripped"), ErrCircuitTripped, "tripped"},
		{InvalidInputError("bad arg"), ErrInvalidInput, "bad arg"},
		{UpstreamFailedError("bad gateway"), ErrUpstreamFailed, "bad gateway"},
		{PluginFailedError("plugin died"), ErrPluginFailed, "plugin died"},
		{GateBlockedError("pacing saturated"), ErrGateBlocked, "pacing saturated"},
		{VerifyFailedError("repo tests failed"), ErrVerifyFailed, "repo tests failed"},
		{SpawnBlockedError("depth limit"), ErrSpawnBlocked, "depth limit"},
		{MCPDeniedError("tool blocked"), ErrMCPDenied, "tool blocked"},
		{WebhookDeniedError("bad sig"), ErrWebhookDenied, "bad sig"},
		{ScorerFailedError("malformed scorer"), ErrScorerFailed, "malformed scorer"},
		{OIDCDeniedError("expired token"), ErrOIDCDenied, "expired token"},
	}
	for _, tc := range cases {
		if !errors.Is(tc.err, tc.sentinel) {
			t.Fatalf("%v does not wrap %v", tc.err, tc.sentinel)
		}
		if !strings.Contains(tc.err.Error(), tc.substr) {
			t.Fatalf("%q missing %q", tc.err.Error(), tc.substr)
		}
	}
}
